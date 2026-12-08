use crate::utils::TruncateExt as _;

#[cfg(any(target_os = "linux", target_os = "none"))]
macro_rules! ex_table_section {
    () => {
        "ex_table,\"aR\""
    };
}

#[cfg(target_os = "windows")]
macro_rules! ex_table_section {
    () => {
        ".extable,\"dr\""
    };
}

#[cfg(target_vendor = "apple")]
macro_rules! ex_table_section {
    () => {
        "__TEXT,__ex_table,regular,no_dead_strip"
    };
}

macro_rules! ex_table_entry {
    ($start:tt, $stop:tt, $recover:tt) => {
        concat!(
            ".pushsection ",
            ex_table_section!(),
            "\n",
            ".balign 4\n",
            ".long ",
            $start,
            " - .\n",
            ".long ",
            $stop,
            " - .\n",
            ".long ",
            $recover,
            " - .\n",
            ".popsection"
        )
    };
}

pub struct Fault;

pub unsafe fn memcpy_fallible(dst: *mut u8, src: *const u8, size: usize) -> Result<(), Fault> {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let qword_count = size / 8;
        let tail_len = size & 7;
        core::arch::asm! {
            "2:",
            "rep movsq",
            "mov rcx, {tail_len}",
            "rep movsb",
            "3:",
            ex_table_entry!("2b", "3b", "{fault}"),
            inout("rdi") dst => _,
            inout("rsi") src => _,
            inout("rcx") qword_count => _,
            tail_len = in(reg) tail_len,
            fault = label { return Err(Fault) }
        }
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm! {
            "2:",
            "cmp {size}, #16",
            "b.lo 20f",
            "30:",
            "ldp {t1}, {t2}, [{src}], #16",
            "stp {t1}, {t2}, [{dst}], #16",
            "sub {size}, {size}, #16",
            "cmp {size}, #16",
            "b.hs 30b",
            "20:",
            "cbz {size}, 3f",
            "21:",
            "ldrb {t1:w}, [{src}], #1",
            "strb {t1:w}, [{dst}], #1",
            "subs {size}, {size}, #1",
            "b.ne 21b",
            "3:",
            ex_table_entry!("2b", "3b", "{fault}"),
            dst = inout(reg) dst => _,
            src = inout(reg) src => _,
            size = inout(reg) size => _,
            t1 = out(reg) _,
            t2 = out(reg) _,
            fault = label { return Err(Fault) }
        }
    }

    Ok(())
}

pub unsafe fn memset_fallible(dst: *mut u8, size: usize) -> Result<(), Fault> {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let qword_count = size / 8;
        let tail_len = size & 7;
        core::arch::asm! {
            "2:",
            "rep stosq",
            "mov rcx, {tail_len}",
            "rep stosb",
            "3:",
            ex_table_entry!("2b", "3b", "{fault}"),
            inout("rdi") dst => _,
            inout("rcx") qword_count => _,
            in("rax") 0u64,
            tail_len = in(reg) tail_len,
            fault = label { return Err(Fault) }
        }
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm! {
            "2:",
            "cmp {size}, #16",
            "b.lo 20f",
            "30:",
            "stp xzr, xzr, [{dst}], #16",
            "sub {size}, {size}, #16",
            "cmp {size}, #16",
            "b.hs 30b",
            "20:",
            "cbz {size}, 3f",
            "21:",
            "strb wzr, [{dst}], #1",
            "subs {size}, {size}, #1",
            "b.ne 21b",
            "3:",
            ex_table_entry!("2b", "3b", "{fault}"),
            dst = inout(reg) dst => _,
            size = inout(reg) size => _,
            fault = label { return Err(Fault) }
        }
    }

    Ok(())
}

#[cfg(target_arch = "x86_64")]
macro_rules! read_fn {
    ($name:ident, $ty:ty, $mov_instr:expr) => {
        pub unsafe fn $name(src: *const $ty) -> Result<$ty, Fault> {
            let value: usize;
            let failed: u32;
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm! {
                    "2:",
                    $mov_instr,
                    "xor {failed:e}, {failed:e}",
                    "3:",
                    ex_table_entry!("2b", "3b", "3b"),
                    src = in(reg) src,
                    dest = out(reg) value,
                    failed = inout(reg) 1 => failed,
                }
            }
            if failed == 0 {
                Ok((value as u64).trunc())
            } else {
                Err(Fault)
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
read_fn!(read_u8_fallible, u8, "movzx {dest:e}, byte ptr [{src}]");
#[cfg(target_arch = "x86_64")]
read_fn!(read_u16_fallible, u16, "movzx {dest:e}, word ptr [{src}]");
#[cfg(target_arch = "x86_64")]
read_fn!(read_u32_fallible, u32, "mov {dest:e}, dword ptr [{src}]");
#[cfg(target_arch = "x86_64")]
read_fn!(read_u64_fallible, u64, "mov {dest:r}, qword ptr [{src}]");

#[cfg(target_arch = "aarch64")]
macro_rules! read_fn {
    ($name:ident, $ty:ty, $load_instr:expr) => {
        pub unsafe fn $name(src: *const $ty) -> Result<$ty, Fault> {
            let value: usize;
            let failed: u32;
            unsafe {
                core::arch::asm! {
                    "2:",
                    $load_instr,
                    "mov {failed:w}, wzr",
                    "3:",
                    ex_table_entry!("2b", "3b", "3b"),
                    src = in(reg) src,
                    dest = out(reg) value,
                    failed = inout(reg) 1u32 => failed,
                }
            }
            if failed == 0 {
                Ok((value as u64).trunc())
            } else {
                Err(Fault)
            }
        }
    };
}

#[cfg(target_arch = "aarch64")]
read_fn!(read_u8_fallible, u8, "ldrb {dest:w}, [{src}]");
#[cfg(target_arch = "aarch64")]
read_fn!(read_u16_fallible, u16, "ldrh {dest:w}, [{src}]");
#[cfg(target_arch = "aarch64")]
read_fn!(read_u32_fallible, u32, "ldr {dest:w}, [{src}]");
#[cfg(target_arch = "aarch64")]
read_fn!(read_u64_fallible, u64, "ldr {dest}, [{src}]");

#[cfg(target_arch = "x86_64")]
macro_rules! write_fn {
    ($name:ident, $ty:ty, $mov_instr:expr) => {
        pub unsafe fn $name(dest: *mut $ty, value: $ty) -> Result<(), Fault> {
            let value: usize = (u64::from(value)).trunc();
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm! {
                    "2:",
                    $mov_instr,
                    "3:",
                    ex_table_entry!("2b", "3b", "{fault}"),
                    src = in(reg) value,
                    dest = in(reg) dest,
                    fault = label { return Err(Fault) }
                }
            }
            Ok(())
        }
    };
}

#[cfg(target_arch = "x86_64")]
write_fn!(write_u8_fallible, u8, "mov byte ptr [{dest}], {src:l}");
#[cfg(target_arch = "x86_64")]
write_fn!(write_u16_fallible, u16, "mov word ptr [{dest}], {src:x}");
#[cfg(target_arch = "x86_64")]
write_fn!(write_u32_fallible, u32, "mov dword ptr [{dest}], {src:e}");
#[cfg(target_arch = "x86_64")]
write_fn!(write_u64_fallible, u64, "mov qword ptr [{dest}], {src:r}");

#[cfg(target_arch = "aarch64")]
macro_rules! write_fn {
    ($name:ident, $ty:ty, $store_instr:expr, $convert:expr) => {
        pub unsafe fn $name(dest: *mut $ty, value: $ty) -> Result<(), Fault> {
            unsafe {
                core::arch::asm! {
                    "2:",
                    $store_instr,
                    "3:",
                    ex_table_entry!("2b", "3b", "{fault}"),
                    src = in(reg) $convert(value),
                    dest = in(reg) dest,
                    fault = label { return Err(Fault) }
                }
            }
            Ok(())
        }
    };
}

#[cfg(target_arch = "aarch64")]
write_fn!(write_u8_fallible, u8, "strb {src:w}, [{dest}]", u32::from);
#[cfg(target_arch = "aarch64")]
write_fn!(write_u16_fallible, u16, "strh {src:w}, [{dest}]", u32::from);
#[cfg(target_arch = "aarch64")]
write_fn!(
    write_u32_fallible,
    u32,
    "str {src:w}, [{dest}]",
    core::convert::identity
);
#[cfg(target_arch = "aarch64")]
write_fn!(
    write_u64_fallible,
    u64,
    "str {src}, [{dest}]",
    core::convert::identity
);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct ExceptionTableEntry {
    start: i32,
    stop: i32,
    fixup: i32,
}

#[cfg(any(target_os = "linux", target_os = "none"))]
fn exception_table() -> &'static [ExceptionTableEntry] {
    unsafe extern "C" {
        #[link_name = "__start_ex_table"]
        static START_EX_TABLE: [ExceptionTableEntry; 0];
        #[link_name = "__stop_ex_table"]
        static STOP_EX_TABLE: [ExceptionTableEntry; 0];
    }

    unsafe {
        core::arch::asm!(concat!(
            ".pushsection ",
            ex_table_section!(),
            "\n",
            ".popsection"
        ));
    }

    unsafe {
        core::slice::from_raw_parts(
            START_EX_TABLE.as_ptr(),
            STOP_EX_TABLE
                .as_ptr()
                .offset_from_unsigned(START_EX_TABLE.as_ptr()),
        )
    }
}

#[cfg(windows)]
#[expect(clippy::cast_ptr_alignment)]
fn exception_table() -> &'static [ExceptionTableEntry] {
    use crate::utils::ReinterpretUnsignedExt as _;

    fn find_section(name: [u8; 8]) -> Option<(*const u8, usize)> {
        use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64;
        use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER;
        use windows_sys::Win32::System::SystemServices::IMAGE_DOS_HEADER;

        unsafe extern "C" {
            safe static __ImageBase: IMAGE_DOS_HEADER;
        }

        let dos_header = &__ImageBase;
        let base_ptr = &raw const __ImageBase;
        let pe = unsafe {
            &*base_ptr
                .byte_add(dos_header.e_lfanew.reinterpret_as_unsigned() as usize)
                .cast::<IMAGE_NT_HEADERS64>()
        };
        let number_of_sections: usize = pe.FileHeader.NumberOfSections.into();

        let sections = unsafe {
            let base = (&raw const pe.OptionalHeader)
                .byte_add(pe.FileHeader.SizeOfOptionalHeader.into())
                .cast::<IMAGE_SECTION_HEADER>();
            core::slice::from_raw_parts(base, number_of_sections)
        };

        sections.iter().find_map(|section| {
            (section.Name == name).then_some({
                unsafe {
                    (
                        base_ptr.byte_add(section.VirtualAddress as usize).cast(),
                        section.Misc.VirtualSize as usize,
                    )
                }
            })
        })
    }

    let Some((start, len)) = find_section(*b".extable") else {
        return &[];
    };
    assert_eq!(len % size_of::<ExceptionTableEntry>(), 0);
    unsafe {
        core::slice::from_raw_parts(
            start.cast::<ExceptionTableEntry>(),
            len / size_of::<ExceptionTableEntry>(),
        )
    }
}

#[cfg(target_vendor = "apple")]
#[expect(clippy::cast_ptr_alignment)]
fn exception_table() -> &'static [ExceptionTableEntry] {
    unsafe extern "C" {
        static __dso_handle: u8;

        fn getsectiondata(
            mhp: *const u8,
            segname: *const core::ffi::c_char,
            sectname: *const core::ffi::c_char,
            size: *mut core::ffi::c_ulong,
        ) -> *mut u8;
    }

    unsafe {
        core::arch::asm!(concat!(
            ".pushsection ",
            ex_table_section!(),
            "\n",
            ".popsection"
        ));
    }

    let mut size: core::ffi::c_ulong = 0;
    let start = unsafe {
        getsectiondata(
            &raw const __dso_handle,
            c"__TEXT".as_ptr(),
            c"__ex_table".as_ptr(),
            &raw mut size,
        )
    };
    if start.is_null() {
        return &[];
    }
    let size = usize::try_from(size).expect("a section is never larger than the address space");
    assert_eq!(size % size_of::<ExceptionTableEntry>(), 0);
    unsafe {
        core::slice::from_raw_parts(
            start.cast::<ExceptionTableEntry>(),
            size / size_of::<ExceptionTableEntry>(),
        )
    }
}

pub fn debug_snapshot_table(out: &mut [(usize, usize, usize)]) -> usize {
    let table = exception_table();
    let reloc = |addr: &i32| -> usize {
        let base = &raw const *addr as usize;
        base.wrapping_add_signed(*addr as isize)
    };
    let n = table.len().min(out.len());
    for (slot, entry) in out.iter_mut().zip(table.iter()).take(n) {
        *slot = (reloc(&entry.start), reloc(&entry.stop), reloc(&entry.fixup));
    }
    n
}

pub fn debug_table_len() -> usize {
    exception_table().len()
}

pub fn search_exception_tables(addr: usize) -> Option<usize> {
    let table = exception_table();
    let reloc = |addr: &i32| -> usize {
        let base = &raw const *addr as usize;
        base.wrapping_add_signed(*addr as isize)
    };
    for entry in table {
        let start = reloc(&entry.start);
        let stop = reloc(&entry.stop);
        if addr >= start && addr < stop {
            return Some(reloc(&entry.fixup));
        }
    }
    None
}
