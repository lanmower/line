// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! ELF loader for Line

use alloc::{ffi::CString, vec::Vec};
use line::{
    fs::{Mode, OFlags},
    mm::linux::{CreatePagesFlags, MappingError, PAGE_SIZE},
    utils::{ReinterpretSignedExt, TruncateExt},
};
use line_common_linux::{MapFlags, errno::Errno, loader::ElfParsedFile};
use thiserror::Error;

use crate::{
    UserPtrMut,
    loader::auxv::{AuxKey, AuxVec},
};

use super::stack::UserStack;
use crate::{ShimFS, ShimPlatform, Task};

// An opened elf file
struct ElfFile<'a, Platform: ShimPlatform, FS: ShimFS> {
    task: &'a Task<Platform, FS>,
    fd: i32,
    load_high: bool,
}

impl<'a, Platform: ShimPlatform, FS: ShimFS> ElfFile<'a, Platform, FS> {
    fn new(task: &'a Task<Platform, FS>, path: impl line::path::Arg) -> Result<Self, Errno> {
        let fd = task
            .sys_open(path, OFlags::RDONLY, Mode::empty())?
            .reinterpret_as_signed();
        Ok(ElfFile {
            task,
            fd,
            load_high: false,
        })
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Drop for ElfFile<'_, Platform, FS> {
    fn drop(&mut self) {
        self.task.sys_close(self.fd).expect("failed to close fd");
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> line_common_linux::loader::ReadAt
    for &'_ ElfFile<'_, Platform, FS>
{
    type Error = Errno;

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), Self::Error> {
        loop {
            if buf.is_empty() {
                return Ok(());
            }
            // Try to read the remaining bytes
            let bytes_read = self.task.sys_read(self.fd, buf, Some(offset.trunc()))?;
            if bytes_read == 0 {
                // reached the end of the file
                return Err(Errno::ENODATA);
            } else {
                // Successfully read some bytes
                buf = &mut buf[bytes_read..];
                offset += bytes_read as u64;
            }
        }
    }

    fn size(&mut self) -> Result<u64, Self::Error> {
        u64::try_from(self.task.sys_fstat(self.fd)?.st_size).map_err(|_| Errno::EOVERFLOW)
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> line_common_linux::loader::MapMemory
    for ElfFile<'_, Platform, FS>
{
    type Error = Errno;

    fn reserve(
        &mut self,
        len: usize,
        align: usize,
        cow_padding_hint: usize,
    ) -> Result<usize, Self::Error> {
        // Allocate a mapping large enough that even if it's maximally misaligned we can
        // still fit `len` bytes, plus `cow_padding_hint` extra bytes of slack at the low end
        // (see `MapMemory::reserve`'s own doc comment) so a CoW-mmap of the first PT_LOAD
        // segment has genuinely `Vmem`-reserved room to place its padded, coarser-aligned view
        // immediately before this reservation -- see `docs/cow-mmap-fixed-address-design.md`.
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE) + cow_padding_hint;
        let hint = if self.load_high {
            // Reserve the interpreter top-down by passing no hint: Line's
            // `get_unmmaped_area` then runs its top-down search and returns
            // the highest free slot (see `line/src/mm/linux.rs`), which is
            // where we want `ld.so` so the low ET_EXEC brk heap below stays
            // uncapped. This needs no explicit `TASK_ADDR_MAX` arithmetic and
            // no reserve-once bookkeeping, and it does not rely on any
            // platform honoring an out-of-range hint.
            0
        } else {
            // `DEFAULT_LOW_ADDR` alone is a single fixed hint shared by every guest ET_DYN/PIE
            // image load, with no randomization at all -- unlike real Linux's ASLR, which exists
            // specifically to avoid two independent processes' preferred load addresses (or a
            // process's own image and another thread's stack) crowding the same narrow address
            // neighborhood under line's shared-real-address-space model. Salting with the
            // guest PID (genuinely distinct per process) spreads successive PIE processes' preferred
            // load addresses across a wider low-address band, real, low-risk hardening for actual
            // `ET_DYN` binaries. NOTE: this does NOT address the specific `gcc`-under-line crash
            // this investigation traced (see `AGENTS.md`) -- that crash's binary is `ET_EXEC` (not
            // `ET_DYN`), which takes the OTHER branch of `loader.rs`'s `load()` (`base_addr = 0`,
            // fixed addresses baked into the ELF, no hint, no reservation, this function's `hint`
            // value never consulted for it) -- confirmed live: this fix compiles and is harmless,
            // but the `ET_EXEC` collision class needs a different fix (in `allocate_pages`'s own
            // foreign-claim/collision handling, not here) -- see `AGENTS.md` for the precise,
            // still-open next step for that.
            // The stride must exceed a whole process image, or it spreads nothing.
            //
            // This was `PAGE_SIZE * 64` -- 256 KiB per pid. A real guest image plus its heap is
            // TENS OF MEGABYTES (Xvfb's own claims here span 0x10040000-0x12144000, ~33 MiB), so
            // consecutive pids' "spread" bases landed deep inside one another and the salt bought
            // nothing. Measured directly: with two concurrently-live processes, pid 4 (Xvfb) and
            // pid 9 (xfwm4) received IDENTICAL claims for both the ELF load base
            // (0x10040000-0x10063000) and the heap (0x11063000-0x11084000). Loading the second
            // process wrote over the first's live memory, and Xvfb then jumped through a NULL
            // function pointer (rip=0x0) and aborted -- which is what kept the XFCE desktop from
            // ever rendering.
            //
            // 256 MiB per pid is wider than any image this runs, and the band wraps at 1024 pids
            // so a long-lived guest cannot walk the hint out of `TASK_ADDR_MAX`. This only moves
            // the PREFERRED address: the hint stays advisory, and every existing collision check
            // (`has_committed_page`, `find_foreign_claim`) still applies on top of it.
            // 4 GiB, not 256 MiB. The first widening (256 KiB -> 256 MiB) stopped Xvfb (~33 MiB
            // of mappings) colliding, but a big guest process spans far more than that: python3
            // pulling in mesa maps a single 130 MiB libLLVM on top of its own image, libs and
            // heap, so consecutive pids at 256 MiB still overlapped and a second python3 crashed
            // with SIGSEGV while a first was live. A whole 32-bit address space per pid is wider
            // than any process this runs. The band still wraps at 1024 pids, which spans 4 TiB --
            // comfortably inside `TASK_ADDR_MAX` (~140 TiB) with room for the OS-picked mappings
            // that live above it.
            const PID_SALT_STRIDE: usize = 4 * 1024 * 1024 * 1024;
            #[allow(
                clippy::cast_sign_loss,
                reason = "pid is always non-negative in practice"
            )]
            let pid_salt = (self.task.pid.get() as usize % 1024).wrapping_mul(PID_SALT_STRIDE);
            super::DEFAULT_LOW_ADDR + pid_salt
        };
        let mapping_ptr = self
            .task
            .sys_mmap(
                hint,
                mapping_len,
                line_common_linux::ProtFlags::PROT_NONE,
                line_common_linux::MapFlags::MAP_ANONYMOUS
                    | line_common_linux::MapFlags::MAP_PRIVATE,
                -1,
                0,
            )?
            .as_usize();

        // See `compute_reserved_regions` for why the trim regions must be
        // computed in page units: `len` (an ELF's `max_vaddr - min_vaddr`
        // span) is in general not page-aligned, and `munmap` rejects
        // non-page-aligned start addresses with EINVAL.
        let regions = line_common_linux::loader::compute_reserved_regions(
            mapping_ptr,
            mapping_len,
            len,
            align,
            cow_padding_hint,
        );
        if let Some((addr, size)) = regions.head_unmap {
            self.task.sys_munmap(UserPtrMut::from_usize(addr), size)?;
        }
        if let Some((addr, size)) = regions.tail_unmap {
            self.task.sys_munmap(UserPtrMut::from_usize(addr), size)?;
        }
        Ok(regions.aligned_ptr)
    }

    fn map_file(
        &mut self,
        address: usize,
        len: usize,
        offset: u64,
        prot: &line_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        self.task.sys_mmap(
            address,
            len,
            prot.flags(),
            MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            self.fd,
            offset.trunc(),
        )?;
        Ok(())
    }

    fn map_zero(
        &mut self,
        address: usize,
        len: usize,
        prot: &line_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        self.task.sys_mmap(
            address,
            len,
            prot.flags(),
            MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            -1,
            0,
        )?;
        Ok(())
    }

    fn protect(
        &mut self,
        address: usize,
        len: usize,
        prot: &line_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        let addr = UserPtrMut::<u8>::from_usize(address);
        self.task.sys_mprotect(addr, len, prot.flags())
    }
}

/// Struct to hold the information needed to start the program
/// (entry point and user stack top).
pub struct ElfLoadInfo {
    pub entry_point: usize,
    pub user_stack_top: usize,
    /// This process's auxiliary vector, serialized in `/proc/[pid]/auxv` form, exactly as written
    /// to the initial stack -- see `UserStack::push_aux`. Carried out of the loader because the
    /// complete vector only exists here: the caller supplies some entries, `load` adds the ones
    /// that depend on where the image landed (`AT_PHDR`, `AT_ENTRY`, `AT_BASE`), and the stack
    /// writer adds `AT_RANDOM` last.
    pub auxv: Vec<u8>,
}

/// Loader for ELF files
pub(crate) struct ElfLoader<'a, Platform: ShimPlatform, FS: ShimFS> {
    path: &'a str,
    main: FileAndParsed<'a, Platform, FS>,
    interp: Option<FileAndParsed<'a, Platform, FS>>,
}

struct FileAndParsed<'a, Platform: ShimPlatform, FS: ShimFS> {
    file: ElfFile<'a, Platform, FS>,
    parsed: ElfParsedFile,
}

impl<'a, Platform: ShimPlatform, FS: ShimFS> FileAndParsed<'a, Platform, FS> {
    fn new(
        task: &'a Task<Platform, FS>,
        path: impl line::path::Arg,
    ) -> Result<Self, ElfLoaderError> {
        let file = ElfFile::new(task, path).map_err(ElfLoaderError::OpenError)?;
        // DIAG (this investigation pass): confirm exactly what this open actually reads,
        // independent of the ELF header parse -- an earlier pass's ELF-header-patch workaround
        // attempt showed the loaded program headers never reflecting an externally-edited/
        // reimported tar's content across many verified-correct attempts; this reads the file's
        // real size plus a small prefix directly to settle whether the FILE CONTENT ITSELF
        // differs from what was staged.
        {
            use line_common_linux::loader::ReadAt as _;
            let mut probe = [0u8; 16];
            let size = (&file).size().ok();
            let read_ok = (&file).read_at(0, &mut probe).is_ok();
            line_util_log::debug!(
                fd:% = file.fd,
                size:? = size,
                read_ok:% = read_ok,
                prefix:? = probe;
                "DIAG elf_load: FileAndParsed::new opened file, size+prefix"
            );
        }
        let mut parsed = line_common_linux::loader::ElfParsedFile::parse(&mut &file)
            .map_err(ElfLoaderError::ParseError)?;

        let syscall_entry_point = task.global.platform.get_syscall_entry_point();

        // Try to parse an embedded trampoline. For pre-patched binaries this
        // succeeds and load_trampoline() will map it. For unpatched binaries
        // (UnpatchedBinary error), the runtime patching during mmap will patch
        // code segments as they are mapped.
        if syscall_entry_point != 0 {
            match parsed.parse_trampoline(&mut &file, syscall_entry_point) {
                Ok(()) | Err(line_common_linux::loader::ElfParseError::UnpatchedBinary) => {
                    // Ok: pre-patched trampoline found, or unpatched binary
                    // that the runtime mmap hook will handle.
                }
                Err(e) => return Err(ElfLoaderError::ParseError(e)),
            }
        }

        Ok(Self { file, parsed })
    }

    /// Load the ELF into guest memory.
    fn load_mapped(
        &mut self,
        platform: &(impl line::platform::RawPointerProvider + line::platform::SystemInfoProvider),
        apply_relocations: bool,
    ) -> Result<line_common_linux::loader::MappingInfo, ElfLoaderError> {
        let syscall_entry_point = self.file.task.global.platform.get_syscall_entry_point();
        // When the platform requires syscall rewriting but the binary has no
        // embedded trampoline, reserve space so that brk starts past the
        // runtime trampoline region.
        let reserve = if syscall_entry_point != 0 && !self.parsed.has_trampoline() {
            Some(line::mm::linux::DEFAULT_RESERVED_SPACE_SIZE)
        } else {
            None
        };
        // DIAG (this investigation pass): dump every PT_LOAD segment's raw header fields right
        // before `load()` performs its BSS zero-fill writes -- a fatal, near-null/garbage-address
        // `write_u8_fallible` fault has been traced (this session) to `ElfParsedFile::load`'s
        // zero-fill call (`line_common_linux/src/loader.rs:466`), and the leading hypothesis is
        // a corrupted/torn read of a program header (`p_vaddr`/`p_filesz`/`p_memsz`) under
        // concurrent fork-heavy access to the same underlying file. If any of these values look
        // implausible (`p_vaddr` far outside the binary's expected load range, `p_filesz >
        // p_memsz` despite the loader's own guard, etc.) right before the crash, that confirms the
        // hypothesis directly.
        for ph in self.parsed.pt_loads_diag() {
            line_util_log::debug!(
                p_vaddr:% = alloc::format!("{:#x}", ph.p_vaddr),
                p_filesz:% = alloc::format!("{:#x}", ph.p_filesz),
                p_memsz:% = alloc::format!("{:#x}", ph.p_memsz),
                p_offset:% = alloc::format!("{:#x}", ph.p_offset),
                p_flags:% = ph.p_flags;
                "DIAG elf_load: PT_LOAD segment"
            );
        }
        // `0x1_0000` (64KiB) is Windows' `MapViewOfFile3` allocation-granularity requirement --
        // the only host this CoW-padding optimization currently supports (see
        // `docs/cow-mmap-fixed-address-design.md`); every other host passes `None` and gets
        // exactly today's behavior (`cow_padding_hint` always `0`).
        #[cfg(target_os = "windows")]
        let cow_alignment = Some(0x1_0000);
        #[cfg(not(target_os = "windows"))]
        let cow_alignment = None;
        let result = self.parsed.load(
            &mut self.file,
            &mut &*platform,
            reserve,
            apply_relocations,
            cow_alignment,
        );
        Ok(result?)
    }
}

impl<'a, Platform: ShimPlatform, FS: ShimFS> ElfLoader<'a, Platform, FS> {
    /// Parses an ELF file from the given path.
    pub fn new(task: &'a Task<Platform, FS>, path: &'a str) -> Result<Self, ElfLoaderError> {
        // DIAG (this investigation pass): warn-level (unlike sys_open's own debug-level path
        // logging) so this survives in captures that use LINE_LOG=warn to actually reach a
        // slow-to-trigger crash without debug-level's much higher verbosity timing it out first.
        line_util_log::debug!(path:% = path; "DIAG elf_load: ElfLoader::new main path");
        // AGENTS.md pass 260: log the load base for every ELF this loader handles so a future
        // guest-exception capture's `rip` can be matched against these ranges by hand to
        // identify which file (and, via the path + `nm`/`objdump` on that exact file, which
        // symbol) actually crashed -- line has no `/proc/self/maps` for the guest to
        // introspect itself, so this is the only available source of file<->address mapping.
        line_util_log::debug!(
            path:% = path;
            "diag-elf-load-path: tracking for future crash-address correlation"
        );
        // Parse the main ELF file.
        let main = FileAndParsed::new(task, path)?;

        // Parse the interpreter ELF file, if any.
        let interp = if let Some(interp_name) = main.parsed.interp(&mut &main.file)? {
            // e.g., /lib64/ld-linux-x86-64.so.2
            line_util_log::debug!(
                interp_name:? = interp_name;
                "DIAG elf_load: ElfLoader::new interp path"
            );
            let mut interp = FileAndParsed::new(task, interp_name)?;
            // Linux places the ET_EXEC interpreter high so brk can grow above
            // the fixed-address main image without hitting ld.so.
            interp.file.load_high = true;
            Some(interp)
        } else {
            None
        };

        Ok(Self { path, main, interp })
    }

    /// Load an ELF file and prepare the stack for the new process.
    pub fn load(
        &mut self,
        argv: Vec<CString>,
        envp: Vec<CString>,
        mut aux: AuxVec,
    ) -> Result<ElfLoadInfo, ElfLoaderError> {
        let global = &self.main.file.task.global;

        // Load the main ELF file first so that it gets privileged addresses.
        //
        // NEVER apply relocations here, for either branch. The real Linux kernel's
        // `binfmt_elf.c` does not process `PT_DYNAMIC`/`R_X86_64_RELATIVE` relocations for
        // ANY ELF type -- it only maps `PT_LOAD` segments at a chosen base and hands off via
        // `AT_PHDR`/`AT_ENTRY`/`AT_BASE`. Relocation is always performed by code that runs
        // AFTER the kernel hands off, never by the kernel itself:
        //  - dynamically-linked (`PT_INTERP` present): `ld.so` relocates both itself and the
        //    main executable via its own internal machinery.
        //  - static-PIE (`ET_DYN`, no `PT_INTERP`): the C library's OWN `_start`/crt code
        //    (glibc's `_dl_relocate_static_pie`, musl's `_dlstart_c`/`__dls2`) unconditionally
        //    self-relocates via its `_DYNAMIC` section before calling `__libc_start_main` --
        //    this is the entire point of static-PIE support: it must work under a kernel with
        //    no relocation-processing capability, so glibc/musl never skip this step and have
        //    no way to detect whether a loader already did it for them.
        // A previous version of this loader applied `R_X86_64_RELATIVE`/RELR relocations here
        // for the static-PIE (no-PT_INTERP) branch, on the mistaken premise that the kernel
        // does this and line needed to emulate it. Live-caught (2026-09-22, `ldconfig`
        // under `debian-xfce`, real static-PIE binary, isolated single-process repro with zero
        // fork/concurrency): the RELR decoder's own relocation formula reads the PRE-EXISTING
        // slot value and adds `base_addr` to it (RELR carries no explicit addend -- the
        // existing content IS the addend, by design). Applying it once here and then AGAIN via
        // glibc's own unconditional self-relocation added `base_addr` TWICE to every
        // RELR-covered slot, corrupting them into doubled/garbage pointers -- confirmed via a
        // live VEH register capture showing `rbx` (a pointer freshly loaded from one such slot)
        // holding almost exactly double a genuine base-address-shaped sibling register, then
        // faulting as `add (%rbx),%rdx` dereferenced it. Removing the external relocation pass
        // entirely (relying solely on the binary's own self-relocation, exactly matching real
        // kernel behavior for every ELF type) is the correct fix, not a narrower "only skip
        // RELR" patch: plain `DT_RELA` `R_X86_64_RELATIVE` fixups are idempotent under double
        // application (same fixed formula, same target, both times) and were merely silently
        // redundant, not visibly broken, so this bug could easily have re-surfaced on the very
        // next static-PIE binary using RELR encoding rather than legacy RELA.
        let info = self.main.load_mapped(global.platform, false)?;

        // Load the interpreter ELF file, if any. The interpreter always
        // self-relocates itself before running any of its own library code,
        // so it must never be relocated externally.
        let interp = if let Some(interp) = &mut self.interp {
            Some(interp.load_mapped(global.platform, false)?)
        } else {
            None
        };

        self.main.file.task.process().pm().set_initial_brk(info.brk);
        aux.insert(AuxKey::AT_PAGESZ, PAGE_SIZE);
        aux.insert(AuxKey::AT_PHDR, info.phdrs_addr);
        aux.insert(AuxKey::AT_PHENT, info.phent_size());
        aux.insert(AuxKey::AT_PHNUM, info.num_phdrs);
        aux.insert(AuxKey::AT_ENTRY, info.entry_point);
        line_util_log::debug!(
            main_base:% = alloc::format!("{:#x}", info.base_addr),
            main_entry:% = alloc::format!("{:#x}", info.entry_point),
            main_phdrs_addr:% = alloc::format!("{:#x}", info.phdrs_addr),
            main_num_phdrs:% = info.num_phdrs,
            interp_base:% = interp.as_ref().map_or_else(|| alloc::string::String::from("none"), |i| alloc::format!("{:#x}", i.base_addr)),
            interp_entry:% = interp.as_ref().map_or_else(|| alloc::string::String::from("none"), |i| alloc::format!("{:#x}", i.entry_point));
            "diag-elf-load: aux vector base/entry values"
        );
        let entry = if let Some(interp) = &interp {
            aux.insert(AuxKey::AT_BASE, interp.base_addr);
            interp.entry_point
        } else {
            info.entry_point
        };

        let sp = unsafe {
            let length = line::mm::linux::NonZeroPageSize::new(super::DEFAULT_STACK_SIZE)
                .expect("DEFAULT_STACK_SIZE is not page-aligned");
            self.main
                .file
                .task
                .process()
                .pm()
                .create_stack_pages(None, length, CreatePagesFlags::empty())
                .map_err(ElfLoaderError::MappingError)?
        };
        let mut stack = UserStack::<Platform>::new(
            UserPtrMut::from_platform_ptr::<Platform>(sp),
            super::DEFAULT_STACK_SIZE,
        )
        .ok_or(ElfLoaderError::InvalidStackAddr)?;
        let auxv = stack
            .init(argv, envp, aux, global.platform, self.path)
            .ok_or(ElfLoaderError::InvalidStackAddr)?;

        Ok(ElfLoadInfo {
            entry_point: entry,
            user_stack_top: stack.get_cur_stack_top(),
            auxv,
        })
    }

    /// Returns the command name from the ELF path.
    pub fn comm(&self) -> &[u8] {
        self.path.rsplit('/').next().unwrap_or("unknown").as_bytes()
    }

    /// Returns the resolved absolute guest path this loader was constructed with -- the same
    /// path `execve` resolved the running binary to. Backs `/proc/self/exe`'s symlink target
    /// (see `line::fs::procfs::ProcSelfInfo::exe_path`'s doc comment).
    pub fn path(&self) -> &str {
        self.path
    }
}

#[derive(Error, Debug)]
pub enum ElfLoaderError {
    #[error("failed to open the ELF file")]
    OpenError(#[from] Errno),
    #[error("failed to parse the ELF file")]
    ParseError(#[from] line_common_linux::loader::ElfParseError<Errno>),
    #[error("failed to load the ELF file")]
    LoadError(#[from] line_common_linux::loader::ElfLoadError<Errno>),
    #[error("invalid stack")]
    InvalidStackAddr,
    #[error("failed to mmap")]
    MappingError(#[from] MappingError),
}

impl From<ElfLoaderError> for line_common_linux::errno::Errno {
    fn from(value: ElfLoaderError) -> Self {
        match value {
            ElfLoaderError::OpenError(e) => e,
            ElfLoaderError::ParseError(e) => e.into(),
            ElfLoaderError::InvalidStackAddr | ElfLoaderError::MappingError(_) => {
                line_common_linux::errno::Errno::ENOMEM
            }
            ElfLoaderError::LoadError(e) => e.into(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(
        dead_code,
        unused_imports,
        reason = "the ELF fixtures are used only by the Linux-only load test"
    )
)]
mod tests {
    extern crate std;

    use alloc::vec::Vec;

    use crate::syscalls::tests::TestPlatform;
    use line::{
        fs::{Mode, OFlags},
        platform::PageManagementProvider,
    };

    use super::*;

    const ELF_HEADER_SIZE: usize = 64;
    const ELF_HEADER_SIZE_U16: u16 = 64;
    const PROGRAM_HEADER_SIZE_U16: u16 = 56;
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    #[cfg(target_arch = "x86_64")]
    const EM_MACHINE: u16 = 62; // EM_X86_64
    #[cfg(target_arch = "aarch64")]
    const EM_MACHINE: u16 = 183; // EM_AARCH64
    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;
    const PF_X: u32 = 1;
    const PF_R: u32 = 4;
    const INTERP_PATH_OFFSET: usize = 0x200;
    const INTERP_PATH: &[u8] = b"/ld.so\0";

    #[derive(Clone, Copy)]
    struct ProgramHeader {
        typ: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
        align: u64,
    }

    fn push_u16(buf: &mut Vec<u8>, value: u16) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(buf: &mut Vec<u8>, value: u64) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn append_elf_header(buf: &mut Vec<u8>, elf_type: u16, entry: u64, phnum: u16) {
        buf.extend_from_slice(b"\x7fELF");
        buf.extend_from_slice(&[2, 1, 1, 0]);
        buf.extend_from_slice(&[0; 8]);
        push_u16(buf, elf_type);
        push_u16(buf, EM_MACHINE);
        push_u32(buf, 1);
        push_u64(buf, entry);
        push_u64(buf, u64::from(ELF_HEADER_SIZE_U16));
        push_u64(buf, 0);
        push_u32(buf, 0);
        push_u16(buf, ELF_HEADER_SIZE_U16);
        push_u16(buf, PROGRAM_HEADER_SIZE_U16);
        push_u16(buf, phnum);
        push_u16(buf, 0);
        push_u16(buf, 0);
        push_u16(buf, 0);
        assert_eq!(buf.len(), ELF_HEADER_SIZE);
    }

    fn append_program_header(buf: &mut Vec<u8>, ph: ProgramHeader) {
        push_u32(buf, ph.typ);
        push_u32(buf, ph.flags);
        push_u64(buf, ph.offset);
        push_u64(buf, ph.vaddr);
        push_u64(buf, ph.vaddr);
        push_u64(buf, ph.filesz);
        push_u64(buf, ph.memsz);
        push_u64(buf, ph.align);
    }

    /// `exec_load_addr` is only meaningful for `ET_EXEC` (ignored otherwise):
    /// unlike `ET_DYN`, which always loads at a hint-picked `0`, an `ET_EXEC`
    /// binary loads at its own linked address exactly as-is, so the caller
    /// must supply one it already knows is free -- see
    /// `et_exec_interpreter_loads_top_down_above_low_heap`'s own probe for
    /// why a compile-time constant can't safely be baked in here instead.
    fn minimal_elf(elf_type: u16, interp: Option<&[u8]>, exec_load_addr: u64) -> Vec<u8> {
        let phnum = if interp.is_some() { 2 } else { 1 };
        let page_size = u64::try_from(PAGE_SIZE).expect("PAGE_SIZE fits u64");
        let entry = if elf_type == ET_EXEC {
            exec_load_addr
        } else {
            0
        };
        let mut buf = Vec::new();
        append_elf_header(&mut buf, elf_type, entry, phnum);
        append_program_header(
            &mut buf,
            ProgramHeader {
                typ: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: if elf_type == ET_EXEC {
                    exec_load_addr
                } else {
                    0
                },
                filesz: page_size,
                memsz: page_size,
                align: page_size,
            },
        );
        if let Some(interp) = interp {
            append_program_header(
                &mut buf,
                ProgramHeader {
                    typ: PT_INTERP,
                    flags: PF_R,
                    offset: u64::try_from(INTERP_PATH_OFFSET).expect("offset fits u64"),
                    vaddr: 0,
                    filesz: u64::try_from(interp.len()).expect("interpreter path length fits u64"),
                    memsz: u64::try_from(interp.len()).expect("interpreter path length fits u64"),
                    align: 1,
                },
            );
        }
        buf.resize(PAGE_SIZE, 0);
        if let Some(interp) = interp {
            buf[INTERP_PATH_OFFSET..INTERP_PATH_OFFSET + interp.len()].copy_from_slice(interp);
        }
        buf
    }

    fn write_file(
        task: &Task<TestPlatform, crate::DefaultFS<TestPlatform>>,
        path: &str,
        data: &[u8],
    ) {
        let fd = task
            .sys_open(path, OFlags::CREAT | OFlags::WRONLY, Mode::RWXU)
            .expect("failed to create test ELF");
        let fd = i32::try_from(fd).expect("fd fits i32");
        task.sys_write(fd, data, None)
            .expect("failed to write test ELF");
        task.sys_close(fd).expect("failed to close test ELF");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn et_exec_interpreter_loads_top_down_above_low_heap() {
        let task = crate::syscalls::tests::init_platform(None);

        // An `ET_EXEC` binary loads at its own linked address exactly as-is
        // (it can't be relocated), so this needs an address it already knows
        // is free right now rather than a hardcoded literal: line checks a
        // fixed-address mmap against its own tracked mappings (seeded at
        // platform-construction time from a snapshot of the real host address
        // space -- see `PageManagementProvider::reserved_pages`'s doc
        // comment), but that snapshot can't account for memory the host
        // allocator claims dynamically afterward, so even an address free at
        // snapshot time can collide for real by the time this test actually
        // runs. Get a genuinely free one with a throwaway hint-based probe
        // mmap, which always avoids every existing mapping, host-reserved or
        // not.
        let probe_len = PAGE_SIZE;
        let exec_load_addr = task
            .sys_mmap(
                0,
                probe_len,
                line_common_linux::ProtFlags::PROT_READ,
                MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .expect("probe mmap for a free ET_EXEC load address");
        task.sys_munmap(exec_load_addr, probe_len)
            .expect("munmap the probe mapping");
        let exec_load_addr = u64::try_from(exec_load_addr.as_usize())
            .expect("guest address fits u64 on every supported target");

        write_file(
            &task,
            "/main",
            &minimal_elf(ET_EXEC, Some(INTERP_PATH), exec_load_addr),
        );
        write_file(&task, "/ld.so", &minimal_elf(ET_DYN, None, 0));

        let mut loader = ElfLoader::new(&task, "/main").expect("loader should parse test ELFs");
        let main = loader
            .main
            .load_mapped(task.global.platform, false)
            .expect("main should load");
        assert_eq!(main.base_addr, 0);

        let interp = loader
            .interp
            .as_mut()
            .expect("test main should have PT_INTERP")
            .load_mapped(task.global.platform, false)
            .expect("interpreter should load");

        // The interpreter must land high — via the top-down search — so the
        // low ET_EXEC brk heap below it is not capped. The exact address is
        // not asserted: `get_unmmaped_area` returns the highest free gap, and
        // host mappings seeded into the userland VMA tree can sit near the top
        // and push that gap below the very top slot (see `mm/linux.rs`). Assert
        // the invariant that matters — placement in the high half of the
        // address space, far above the low-heap region — not one exact slot.
        let addr_max = <TestPlatform as PageManagementProvider<{ PAGE_SIZE }>>::TASK_ADDR_MAX;
        assert!(
            interp.base_addr >= addr_max / 2,
            "ET_EXEC interpreter loaded at {:#x}, near the low-heap region {:#x} rather than top-down high (>= {:#x})",
            interp.base_addr,
            crate::loader::DEFAULT_LOW_ADDR,
            addr_max / 2,
        );
    }
}
