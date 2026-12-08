use alloc::{collections::btree_map::BTreeMap, ffi::CString, vec::Vec};
use core::marker::PhantomData;
use line::utils::ReinterpretSignedExt as _;

use crate::{
    ShimPlatform, UserPtrMut,
    loader::auxv::{AuxKey, AuxVec},
};

pub(super) struct UserStack<Platform: ShimPlatform> {
    stack_top: UserPtrMut<u8>,
    #[expect(dead_code, reason = "should we remove this?")]
    len: usize,
    pos: usize,
    _platform: PhantomData<Platform>,
}

impl<Platform: ShimPlatform> UserStack<Platform> {
    const STACK_ALIGNMENT: usize = 16;

    pub(super) fn new(stack_top: UserPtrMut<u8>, len: usize) -> Option<Self> {
        if !stack_top.as_usize().is_multiple_of(Self::STACK_ALIGNMENT) {
            return None;
        }
        if !len.is_multiple_of(Self::STACK_ALIGNMENT) {
            return None;
        }
        Some(Self {
            stack_top,
            len,
            pos: len,
            _platform: PhantomData,
        })
    }

    pub(super) fn get_cur_stack_top(&self) -> usize {
        self.stack_top.as_usize() + self.pos
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let _end = isize::try_from(self.pos).ok()?;
        self.pos = self.pos.checked_sub(bytes.len())?;
        self.stack_top
            .copy_from_slice::<Platform>(self.pos, bytes)?;
        Some(())
    }

    fn push_usize(&mut self, val: usize) -> Option<()> {
        self.push_bytes(&val.to_le_bytes())
    }

    fn push_cstring(&mut self, val: &CString) -> Option<()> {
        let bytes = val.as_bytes_with_nul();
        self.push_bytes(bytes)
    }

    fn push_cstrings(&mut self, vals: &[CString]) -> Option<Vec<usize>> {
        let mut offsets = alloc::vec![0usize; vals.len()];
        for (i, val) in vals.iter().enumerate().rev() {
            self.push_cstring(val)?;
            offsets[i] = self.pos;
        }
        Some(offsets)
    }

    fn push_pointers(&mut self, offsets: Vec<usize>) -> Option<()> {
        self.push_usize(0)?;
        let size = offsets.len().checked_mul(size_of::<usize>())?;
        self.pos = self.pos.checked_sub(size)?;
        let ptr: UserPtrMut<usize> = UserPtrMut::from_usize(self.stack_top.as_usize() + self.pos);
        for (i, p) in offsets.iter().enumerate() {
            let addr: usize = self.stack_top.as_usize() + *p;
            ptr.write_at_offset::<Platform>(i.reinterpret_as_signed(), addr)?;
        }
        Some(())
    }

    fn push_aux(&mut self, aux: AuxVec) -> Option<Vec<u8>> {
        let mut serialized = Vec::with_capacity((aux.len() + 1) * 2 * size_of::<usize>());
        for (key, val) in &aux {
            serialized.extend_from_slice(&(*key as usize).to_ne_bytes());
            serialized.extend_from_slice(&val.to_ne_bytes());
        }
        serialized.extend_from_slice(&(AuxKey::AT_NULL as usize).to_ne_bytes());
        serialized.extend_from_slice(&0usize.to_ne_bytes());

        self.push_usize(0)?;
        self.push_usize(AuxKey::AT_NULL as usize)?;
        for (key, val) in aux {
            self.push_usize(val)?;
            self.push_usize(key as usize)?;
        }
        Some(serialized)
    }

    pub(super) fn init(
        &mut self,
        argv: Vec<CString>,
        env: Vec<CString>,
        mut aux: BTreeMap<AuxKey, usize>,
        platform: &impl line::platform::CrngProvider,
        execfn_path: &str,
    ) -> Option<Vec<u8>> {
        self.pos = self.pos.checked_sub(size_of::<usize>())?;
        self.stack_top
            .write_at_offset::<Platform>(isize::try_from(self.pos).ok()?, 0)?;

        let execfn = CString::new(execfn_path).ok()?;
        self.push_cstring(&execfn)?;
        aux.insert(AuxKey::AT_EXECFN, self.stack_top.as_usize() + self.pos);

        let envp = self.push_cstrings(&env)?;
        let argvp = self.push_cstrings(&argv)?;

        let mut random_bytes = [0u8; 16];
        platform.fill_bytes_crng(&mut random_bytes);
        self.push_bytes(&random_bytes)?;
        aux.insert(AuxKey::AT_RANDOM, self.stack_top.as_usize() + self.pos);

        let align_down = |pos: usize, alignment: usize| -> usize {
            debug_assert!(alignment.is_power_of_two());
            pos & !(alignment - 1)
        };

        self.pos = align_down(self.pos, size_of::<usize>());
        let len = (aux.len() + 1) * 2 + envp.len() + 1 + argvp.len() + 1 + 1;
        let size = len * size_of::<usize>();
        let final_pos = self.pos.checked_sub(size)?;
        self.pos -= final_pos - align_down(final_pos, Self::STACK_ALIGNMENT);

        let serialized_auxv = self.push_aux(aux)?;
        self.push_pointers(envp)?;
        self.push_pointers(argvp)?;

        self.push_usize(argv.len())?;
        assert_eq!(self.pos, align_down(self.pos, Self::STACK_ALIGNMENT));
        Some(serialized_auxv)
    }
}
