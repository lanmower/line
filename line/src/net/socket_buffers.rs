use core::alloc::Layout;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp;
use smoltcp::storage::{PacketBuffer, PacketMetadata, RingBuffer};

use super::{MAX_PACKET_COUNT, MAX_SOCKETS, SOCKET_RING_SIZE};
use crate::platform::SharedKernelStateProvider;

const MAX_DATA_SLOTS: usize = 2 * MAX_SOCKETS;
const MAX_META_SLOTS: usize = 64;
const META_SLOT_SIZE: usize = 4096;
const SLOT_ALIGN: usize = 4096;

const _: () = assert!(
    core::mem::size_of::<PacketMetadata<udp::UdpMetadata>>() * MAX_PACKET_COUNT <= META_SLOT_SIZE
);
const _: () = assert!(core::mem::align_of::<PacketMetadata<udp::UdpMetadata>>() <= SLOT_ALIGN);

struct Pool<const N: usize> {
    base: usize,
    slot_size: usize,
    slots: usize,
    used: [bool; N],
}

impl<const N: usize> Pool<N> {
    fn new<P: SharedKernelStateProvider>(platform: &P, slot_size: usize) -> Self {
        let mut slots = N;
        while slots > 0 {
            if let Ok(layout) = Layout::from_size_align(slots * slot_size, SLOT_ALIGN)
                && let Some(ptr) = platform.shared_kernel_arena_alloc_bytes(layout)
            {
                return Self {
                    base: ptr.as_ptr() as usize,
                    slot_size,
                    slots,
                    used: [false; N],
                };
            }
            slots /= 2;
        }
        Self {
            base: 0,
            slot_size,
            slots: 0,
            used: [false; N],
        }
    }

    fn alloc(&mut self) -> Option<(u16, &'static mut [u8])> {
        let idx = self.used[..self.slots].iter().position(|used| !*used)?;
        self.used[idx] = true;
        let slot = unsafe {
            core::slice::from_raw_parts_mut(
                (self.base + idx * self.slot_size) as *mut u8,
                self.slot_size,
            )
        };
        slot.fill(0);
        Some((u16::try_from(idx).ok()?, slot))
    }

    fn free(&mut self, idx: u16) {
        if let Some(used) = self.used.get_mut(usize::from(idx)) {
            *used = false;
        }
    }

    fn reset(&mut self) {
        self.used = [false; N];
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Claim {
    data: [u16; 4],
    ndata: u8,
    meta: [u16; 4],
    nmeta: u8,
}

impl Claim {
    const fn new() -> Self {
        Self {
            data: [0; 4],
            ndata: 0,
            meta: [0; 4],
            nmeta: 0,
        }
    }
}

pub(crate) struct SocketBuffers {
    data: Pool<MAX_DATA_SLOTS>,
    meta: Pool<MAX_META_SLOTS>,
    owners: [Option<(SocketHandle, Claim)>; MAX_SOCKETS],
}

impl SocketBuffers {
    pub(crate) fn new<P: SharedKernelStateProvider>(platform: &P) -> Self {
        Self {
            data: Pool::new(platform, SOCKET_RING_SIZE),
            meta: Pool::new(platform, META_SLOT_SIZE),
            owners: core::array::from_fn(|_| None),
        }
    }

    fn data_slot(&mut self, claim: &mut Claim) -> Option<&'static mut [u8]> {
        let (idx, slot) = self.data.alloc()?;
        claim.data[usize::from(claim.ndata)] = idx;
        claim.ndata += 1;
        Some(slot)
    }

    fn meta_slice(
        &mut self,
        claim: &mut Claim,
    ) -> Option<&'static mut [PacketMetadata<udp::UdpMetadata>]> {
        let (idx, slot) = self.meta.alloc()?;
        claim.meta[usize::from(claim.nmeta)] = idx;
        claim.nmeta += 1;
        #[allow(
            clippy::cast_ptr_alignment,
            reason = "the slot is aligned to SLOT_ALIGN, which the const assertions above check against PacketMetadata"
        )]
        let ptr = slot.as_mut_ptr().cast::<PacketMetadata<udp::UdpMetadata>>();
        for i in 0..MAX_PACKET_COUNT {
            unsafe { ptr.add(i).write(PacketMetadata::EMPTY) };
        }
        Some(unsafe { core::slice::from_raw_parts_mut(ptr, MAX_PACKET_COUNT) })
    }

    pub(crate) fn tcp(
        &mut self,
    ) -> Option<(RingBuffer<'static, u8>, RingBuffer<'static, u8>, Claim)> {
        let mut claim = Claim::new();
        let rx = self.data_slot(&mut claim);
        let tx = self.data_slot(&mut claim);
        if let (Some(rx), Some(tx)) = (rx, tx) {
            Some((RingBuffer::new(rx), RingBuffer::new(tx), claim))
        } else {
            self.abandon(claim);
            None
        }
    }

    pub(crate) fn udp(
        &mut self,
    ) -> Option<(
        PacketBuffer<'static, udp::UdpMetadata>,
        PacketBuffer<'static, udp::UdpMetadata>,
        Claim,
    )> {
        let mut claim = Claim::new();
        let rx_meta = self.meta_slice(&mut claim);
        let rx_data = self.data_slot(&mut claim);
        let tx_meta = self.meta_slice(&mut claim);
        let tx_data = self.data_slot(&mut claim);
        if let (Some(rm), Some(rd), Some(tm), Some(td)) = (rx_meta, rx_data, tx_meta, tx_data) {
            Some((PacketBuffer::new(rm, rd), PacketBuffer::new(tm, td), claim))
        } else {
            self.abandon(claim);
            None
        }
    }

    pub(crate) fn adopt(&mut self, handle: SocketHandle, claim: Claim) {
        self.release(handle);
        if let Some(slot) = self.owners.iter_mut().find(|o| o.is_none()) {
            *slot = Some((handle, claim));
        } else {
            self.abandon(claim);
        }
    }

    pub(crate) fn release(&mut self, handle: SocketHandle) {
        let claim = self
            .owners
            .iter_mut()
            .find(|o| o.is_some_and(|(h, _)| h == handle))
            .and_then(Option::take);
        if let Some((_, claim)) = claim {
            self.abandon(claim);
        }
    }

    pub(crate) fn abandon(&mut self, claim: Claim) {
        for idx in &claim.data[..usize::from(claim.ndata)] {
            self.data.free(*idx);
        }
        for idx in &claim.meta[..usize::from(claim.nmeta)] {
            self.meta.free(*idx);
        }
    }

    pub(crate) fn reset(&mut self) {
        self.data.reset();
        self.meta.reset();
        self.owners = core::array::from_fn(|_| None);
    }
}
