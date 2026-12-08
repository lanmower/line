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
            let bytes_read = self.task.sys_read(self.fd, buf, Some(offset.trunc()))?;
            if bytes_read == 0 {
                return Err(Errno::ENODATA);
            } else {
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
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE) + cow_padding_hint;
        let hint = if self.load_high {
            0
        } else {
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

pub struct ElfLoadInfo {
    pub entry_point: usize,
    pub user_stack_top: usize,
    pub auxv: Vec<u8>,
}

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
        let mut parsed = line_common_linux::loader::ElfParsedFile::parse(&mut &file)
            .map_err(ElfLoaderError::ParseError)?;

        let syscall_entry_point = task.global.platform.get_syscall_entry_point();

        if syscall_entry_point != 0 {
            match parsed.parse_trampoline(&mut &file, syscall_entry_point) {
                Ok(()) | Err(line_common_linux::loader::ElfParseError::UnpatchedBinary) => {}
                Err(e) => return Err(ElfLoaderError::ParseError(e)),
            }
        }

        Ok(Self { file, parsed })
    }

    fn load_mapped(
        &mut self,
        platform: &(impl line::platform::RawPointerProvider + line::platform::SystemInfoProvider),
        apply_relocations: bool,
    ) -> Result<line_common_linux::loader::MappingInfo, ElfLoaderError> {
        let syscall_entry_point = self.file.task.global.platform.get_syscall_entry_point();
        let reserve = if syscall_entry_point != 0 && !self.parsed.has_trampoline() {
            Some(line::mm::linux::DEFAULT_RESERVED_SPACE_SIZE)
        } else {
            None
        };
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
    pub fn new(task: &'a Task<Platform, FS>, path: &'a str) -> Result<Self, ElfLoaderError> {
        let main = FileAndParsed::new(task, path)?;

        let interp = if let Some(interp_name) = main.parsed.interp(&mut &main.file)? {
            let mut interp = FileAndParsed::new(task, interp_name)?;
            interp.file.load_high = true;
            Some(interp)
        } else {
            None
        };

        Ok(Self { path, main, interp })
    }

    pub fn load(
        &mut self,
        argv: Vec<CString>,
        envp: Vec<CString>,
        mut aux: AuxVec,
    ) -> Result<ElfLoadInfo, ElfLoaderError> {
        let global = &self.main.file.task.global;

        let info = self.main.load_mapped(global.platform, false)?;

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

    pub fn comm(&self) -> &[u8] {
        self.path.rsplit('/').next().unwrap_or("unknown").as_bytes()
    }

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
    const EM_MACHINE: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    const EM_MACHINE: u16 = 183;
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
