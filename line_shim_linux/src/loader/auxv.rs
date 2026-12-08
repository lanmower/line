use crate::{ShimFS, ShimPlatform, Task};

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum AuxKey {
    AT_NULL = 0,
    AT_IGNORE = 1,
    AT_EXECFD = 2,
    AT_PHDR = 3,
    AT_PHENT = 4,
    AT_PHNUM = 5,
    AT_PAGESZ = 6,
    AT_BASE = 7,
    AT_FLAGS = 8,
    AT_ENTRY = 9,
    AT_NOTELF = 10,
    AT_UID = 11,
    AT_EUID = 12,
    AT_GID = 13,
    AT_EGID = 14,
    AT_PLATFORM = 15,
    AT_HWCAP = 16,
    AT_CLKTCK = 17,

    AT_SECURE = 23,
    AT_BASE_PLATFORM = 24,
    AT_RANDOM = 25,
    AT_HWCAP2 = 26,

    AT_EXECFN = 31,
    AT_SYSINFO = 32,
    AT_SYSINFO_EHDR = 33,
}

pub type AuxVec = alloc::collections::btree_map::BTreeMap<AuxKey, usize>;

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub fn init_auxv(&self) -> AuxVec {
        let mut aux = AuxVec::new();

        let user_info = self.creds();
        aux.insert(AuxKey::AT_UID, user_info.uid as usize);
        aux.insert(AuxKey::AT_EUID, user_info.euid as usize);
        aux.insert(AuxKey::AT_GID, user_info.gid as usize);
        aux.insert(AuxKey::AT_EGID, user_info.egid as usize);
        aux.insert(AuxKey::AT_SECURE, 0);

        if let Some(vdso_base) = self.global.platform.get_vdso_address() {
            aux.insert(AuxKey::AT_SYSINFO_EHDR, vdso_base);
        }

        aux
    }
}
