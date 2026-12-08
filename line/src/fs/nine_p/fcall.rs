use super::transport;
use alloc::{borrow::Cow, vec::Vec};
use bitflags::bitflags;
use zerocopy::{FromBytes as _, IntoBytes as _};

pub(super) type Fid = u32;

pub(super) const NOTAG: u16 = !0;

pub(super) const NOFID: u32 = !0;

pub(super) const NONUNAME: u32 = !0;

pub(super) const IOHDRSZ: u32 = 24;

pub(super) const READDIRHDRSZ: u32 = 24;

pub(super) const MAXWELEM: usize = 13;

macro_rules! Serializer {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident $(<$lt:lifetime>)? {
            $(
                $(#[$fmeta:meta])*
                $fvis:vis $field:ident : $fty:tt $(<$flt:lifetime>)?
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name $(<$lt>)? {
            $(
                $(#[$fmeta])*
                $fvis $field : $fty $(<$flt>)?,
            )*
        }

        impl $(<$lt>)? $name $(<$lt>)? {
            #[allow(unused_variables)]
            fn encode_to<W: transport::Write>(&self, w: &mut W) -> Result<(), transport::WriteError> {
                $(Serializer!(@encode w, self.$field, $fty $(<$flt>)?);)*
                Ok(())
            }

            #[allow(unused_variables)]
            fn decode_from(d: &mut Serializer!(@decoder_ty $($lt)?)) -> Result<Self, super::Error> {
                Ok(Self {
                    $($field: Serializer!(@decode d, $fty $(<$flt>)?),)*
                })
            }
        }
    };

    (@decoder_ty $lt:lifetime) => { FcallDecoder<$lt> };
    (@decoder_ty) => { FcallDecoder<'_> };

    (@encode $w:ident, $val:expr, FcallStr $(<$lt:lifetime>)?) => {
        encode_str($w, &$val)?;
    };
    (@encode $w:ident, $val:expr, VecFcallStr $(<$lt:lifetime>)?) => {
        encode_vec_str($w, &$val)?;
    };
    (@encode $w:ident, $val:expr, VecQid) => {
        encode_vec_qid($w, &$val)?;
    };
    (@encode $w:ident, $val:expr, DataBuf $(<$lt:lifetime>)?) => {
        encode_data_buf($w, &$val)?;
    };
    (@encode $w:ident, $val:expr, u8) => { encode_le($w, $val)?; };
    (@encode $w:ident, $val:expr, u16) => { encode_le($w, $val)?; };
    (@encode $w:ident, $val:expr, u32) => { encode_le($w, $val)?; };
    (@encode $w:ident, $val:expr, u64) => { encode_le($w, $val)?; };
    (@encode $w:ident, $val:expr, $ty:tt $(<$lt:lifetime>)?) => {
        $val.encode_to($w)?;
    };

    (@decode $d:ident, FcallStr $(<$lt:lifetime>)?) => {
        $d.decode_str()?
    };
    (@decode $d:ident, VecFcallStr $(<$lt:lifetime>)?) => {
        $d.decode_vec_str()?
    };
    (@decode $d:ident, VecQid) => {
        $d.decode_vec_qid()?
    };
    (@decode $d:ident, DataBuf $(<$lt:lifetime>)?) => {
        $d.decode_data_buf()?
    };
    (@decode $d:ident, u8) => { $d.decode_le::<u8>()? };
    (@decode $d:ident, u16) => { $d.decode_le::<u16>()? };
    (@decode $d:ident, u32) => { $d.decode_le::<u32>()? };
    (@decode $d:ident, u64) => { $d.decode_le::<u64>()? };
    (@decode $d:ident, $ty:tt $(<$lt:lifetime>)?) => {
        $ty::decode_from($d)?
    };
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LOpenFlags: u32 {
        const O_RDONLY    = 0;
        const O_WRONLY    = 1;
        const O_RDWR    = 2;

        const O_CREAT = 0o100;
        const O_EXCL = 0o200;
        const O_NOCTTY = 0o400;
        const O_TRUNC = 0o1000;
        const O_APPEND = 0o2000;
        const O_NONBLOCK = 0o4000;
        const O_DSYNC = 0o10000;
        const FASYNC = 0o20000;
        const O_DIRECT = 0o40000;
        const O_LARGEFILE = 0o100000;
        const O_DIRECTORY = 0o200000;
        const O_NOFOLLOW = 0o400000;
        const O_NOATIME = 0o1000000;
        const O_CLOEXEC = 0o2000000;
        const O_SYNC = 0o4000000;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LockType: u8 {
        const RDLOCK    = 0;
        const WRLOCK    = 1;
        const UNLOCK    = 2;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LockFlag: u32 {
        const BLOCK     = 1;
        const RECLAIM   = 2;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LockStatus: u8 {
        const SUCCESS   = 0;
        const BLOCKED   = 1;
        const ERROR     = 2;
        const GRACE     = 3;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct QidType: u8 {
        const DIR       = 0x80;
        const APPEND    = 0x40;
        const EXCL      = 0x20;
        const MOUNT     = 0x10;
        const AUTH      = 0x08;
        const TMP       = 0x04;
        const SYMLINK   = 0x02;
        const LINK      = 0x01;
        const FILE      = 0x00;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct GetattrMask: u64 {
        const MODE          = 0x00000001;
        const NLINK         = 0x00000002;
        const UID           = 0x00000004;
        const GID           = 0x00000008;
        const RDEV          = 0x00000010;
        const ATIME         = 0x00000020;
        const MTIME         = 0x00000040;
        const CTIME         = 0x00000080;
        const INO           = 0x00000100;
        const SIZE          = 0x00000200;
        const BLOCKS        = 0x00000400;

        const BTIME         = 0x00000800;
        const GEN           = 0x00001000;
        const DATA_VERSION  = 0x00002000;

        const BASIC         = 0x000007ff;
        const ALL           = 0x00003fff;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct SetattrMask: u32 {
        const MODE      = 0x00000001;
        const UID       = 0x00000002;
        const GID       = 0x00000004;
        const SIZE      = 0x00000008;
        const ATIME     = 0x00000010;
        const MTIME     = 0x00000020;
        const CTIME     = 0x00000040;
        const ATIME_SET = 0x00000080;
        const MTIME_SET = 0x00000100;
    }
}

pub(super) type FcallStr<'a> = Cow<'a, [u8]>;

type VecFcallStr<'a> = Vec<FcallStr<'a>>;
type VecQid = Vec<Qid>;
type DataBuf<'a> = Cow<'a, [u8]>;

macro_rules! impl_bitflags_serializer {
    ($($name:ident),* $(,)?) => {
        $(
            impl $name {
                fn encode_to<W: transport::Write>(&self, w: &mut W) -> Result<(), transport::WriteError> {
                    encode_le(w, self.bits())
                }

                fn decode_from(d: &mut FcallDecoder<'_>) -> Result<Self, super::Error> {
                    Ok(Self::from_bits_truncate(d.decode_le()?))
                }
            }
        )*
    };
}

impl_bitflags_serializer! {
    LOpenFlags,
    GetattrMask,
    SetattrMask,
    LockStatus,
    LockFlag,
    LockType,
    QidType,
}

#[derive(Clone, Debug)]
pub(super) struct DirEntryData<'a> {
    pub(super) data: Vec<DirEntry<'a>>,
}

impl<'a> DirEntryData<'a> {
    fn size(&self) -> u64 {
        self.data.iter().fold(0, |a, e| a + e.size())
    }

    fn encode_to<W: transport::Write>(&self, w: &mut W) -> Result<(), transport::WriteError> {
        encode_le(
            w,
            u32::try_from(self.size()).map_err(|_| transport::WriteError)?,
        )?;
        for e in &self.data {
            e.encode_to(w)?;
        }
        Ok(())
    }

    fn decode_from(d: &mut FcallDecoder<'a>) -> Result<Self, super::Error> {
        let len = d.decode_le::<u32>()? as usize;
        if len > d.buf.len() {
            return Err(super::Error::InvalidResponse);
        }
        let end_len = d.buf.len() - len;
        let mut v = Vec::new();
        while d.buf.len() > end_len {
            v.push(DirEntry::decode_from(d)?);
        }
        if d.buf.len() != end_len {
            return Err(super::Error::InvalidResponse);
        }
        Ok(DirEntryData { data: v })
    }
}

crate::utilities::macros::repr_enum! {
    #[derive(Copy, Clone, Debug)]
    enum FcallType: u8, from_u8 {
        Rlerror = 7,
        Tstatfs = 8,
        Rstatfs = 9,
        Tlopen = 12,
        Rlopen = 13,
        Tlcreate = 14,
        Rlcreate = 15,
        Tsymlink = 16,
        Rsymlink = 17,
        Tmknod = 18,
        Rmknod = 19,
        Trename = 20,
        Rrename = 21,
        Treadlink = 22,
        Rreadlink = 23,
        Tgetattr = 24,
        Rgetattr = 25,
        Tsetattr = 26,
        Rsetattr = 27,
        Txattrwalk = 30,
        Rxattrwalk = 31,
        Txattrcreate = 32,
        Rxattrcreate = 33,
        Treaddir = 40,
        Rreaddir = 41,
        Tfsync = 50,
        Rfsync = 51,
        Tlock = 52,
        Rlock = 53,
        Tgetlock = 54,
        Rgetlock = 55,
        Tlink = 70,
        Rlink = 71,
        Tmkdir = 72,
        Rmkdir = 73,
        Trenameat = 74,
        Rrenameat = 75,
        Tunlinkat = 76,
        Runlinkat = 77,

        Tversion = 100,
        Rversion = 101,
        Tauth = 102,
        Rauth = 103,
        Tattach = 104,
        Rattach = 105,
        Tflush = 108,
        Rflush = 109,
        Twalk = 110,
        Rwalk = 111,
        Tread = 116,
        Rread = 117,
        Twrite = 118,
        Rwrite = 119,
        Tclunk = 120,
        Rclunk = 121,
        Tremove = 122,
        Rremove = 123,
    }
}

Serializer! {
    #[derive(Clone, Debug, Copy)]
    pub(super) struct Qid {
        pub(super) typ: QidType,
        pub(super) version: u32,
        pub(super) path: u64,
    }
}

Serializer! {
    #[derive(Clone, Debug, Copy)]
    struct Statfs {
        typ: u32,
        bsize: u32,
        blocks: u64,
        bfree: u64,
        bavail: u64,
        files: u64,
        ffree: u64,
        fsid: u64,
        namelen: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug, Copy, Default)]
    pub(super) struct Time {
        pub(super) sec: u64,
        pub(super) nsec: u64,
    }
}

Serializer! {
    #[derive(Clone, Debug, Copy)]
    pub(super) struct Stat {
        pub(super) mode: u32,
        pub(super) uid: u32,
        pub(super) gid: u32,
        pub(super) nlink: u64,
        pub(super) rdev: u64,
        pub(super) size: u64,
        pub(super) blksize: u64,
        pub(super) blocks: u64,
        pub(super) atime: Time,
        pub(super) mtime: Time,
        pub(super) ctime: Time,
        pub(super) btime: Time,
        pub(super) generation: u64,
        pub(super) data_version: u64,
    }
}

Serializer! {
    #[derive(Clone, Debug, Copy, Default)]
    pub(super) struct SetAttr {
        pub(super) mode: u32,
        pub(super) uid: u32,
        pub(super) gid: u32,
        pub(super) size: u64,
        pub(super) atime: Time,
        pub(super) mtime: Time,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct DirEntry<'a> {
        pub(super) qid: Qid,
        pub(super) offset: u64,
        pub(super) typ: u8,
        pub(super) name: FcallStr<'a>,
    }
}

impl DirEntry<'_> {
    pub(super) fn into_owned(self) -> DirEntry<'static> {
        DirEntry {
            qid: self.qid,
            offset: self.offset,
            typ: self.typ,
            name: Cow::Owned(self.name.into_owned()),
        }
    }

    fn size(&self) -> u64 {
        (13 + 8 + 1 + 2 + self.name.len()) as u64
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Flock<'a> {
        typ: LockType,
        flags: LockFlag,
        start: u64,
        length: u64,
        proc_id: u32,
        client_id: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    struct Getlock<'a> {
        typ: LockType,
        start: u64,
        length: u64,
        proc_id: u32,
        client_id: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rlerror {
        pub(super) ecode: u32,
    }
}

impl core::fmt::Display for Rlerror {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Remote error: {}", self.ecode)
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tattach<'a> {
        pub(super) fid: u32,
        pub(super) afid: u32,
        pub(super) uname: FcallStr<'a>,
        pub(super) aname: FcallStr<'a>,
        pub(super) n_uname: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rattach {
        pub(super) qid: Qid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tstatfs {
        fid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rstatfs {
        statfs: Statfs,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tlopen {
        pub(super) fid: u32,
        pub(super) flags: LOpenFlags,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rlopen {
        pub(super) qid: Qid,
        pub(super) iounit: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tlcreate<'a> {
        pub(super) fid: u32,
        pub(super) name: FcallStr<'a>,
        pub(super) flags: LOpenFlags,
        pub(super) mode: u32,
        pub(super) gid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rlcreate {
        pub(super) qid: Qid,
        pub(super) iounit: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tsymlink<'a> {
        fid: u32,
        name: FcallStr<'a>,
        symtgt: FcallStr<'a>,
        gid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rsymlink {
        qid: Qid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tmknod<'a> {
        dfid: u32,
        name: FcallStr<'a>,
        mode: u32,
        major: u32,
        minor: u32,
        gid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rmknod {
        qid: Qid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Trename<'a> {
        pub(super) fid: u32,
        pub(super) dfid: u32,
        pub(super) name: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rrename {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Treadlink {
        fid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rreadlink<'a> {
        target: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tgetattr {
        pub(super) fid: u32,
        pub(super) req_mask: GetattrMask,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rgetattr {
        pub(super) valid: GetattrMask,
        pub(super) qid: Qid,
        pub(super) stat: Stat,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tsetattr {
        pub(super) fid: u32,
        pub(super) valid: SetattrMask,
        pub(super) stat: SetAttr,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rsetattr {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Txattrwalk<'a> {
        fid: u32,
        new_fid: u32,
        name: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rxattrwalk {
        size: u64,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Txattrcreate<'a> {
        fid: u32,
        name: FcallStr<'a>,
        attr_size: u64,
        flags: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rxattrcreate {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Treaddir {
        pub(super) fid: u32,
        pub(super) offset: u64,
        pub(super) count: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rreaddir<'a> {
        pub(super) data: DirEntryData<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tfsync {
        pub(super) fid: u32,
        pub(super) datasync: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rfsync {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tlock<'a> {
        fid: u32,
        flock: Flock<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rlock {
        status: LockStatus,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tgetlock<'a> {
        fid: u32,
        flock: Getlock<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rgetlock<'a> {
        flock: Getlock<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tlink<'a> {
        dfid: u32,
        fid: u32,
        name: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rlink {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tmkdir<'a> {
        pub(super) dfid: u32,
        pub(super) name: FcallStr<'a>,
        pub(super) mode: u32,
        pub(super) gid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rmkdir {
        pub(super) qid: Qid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Trenameat<'a> {
        olddfid: u32,
        oldname: FcallStr<'a>,
        newdfid: u32,
        newname: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rrenameat {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tunlinkat<'a> {
        pub(super) dfid: u32,
        pub(super) name: FcallStr<'a>,
        pub(super) flags: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Runlinkat {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tauth<'a> {
        afid: u32,
        uname: FcallStr<'a>,
        aname: FcallStr<'a>,
        n_uname: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rauth {
        aqid: Qid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tversion<'a> {
        pub(super) msize: u32,
        pub(super) version: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rversion<'a> {
        pub(super) msize: u32,
        pub(super) version: FcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tflush {
        oldtag: u16,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rflush {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Twalk<'a> {
        pub(super) fid: u32,
        pub(super) new_fid: u32,
        pub(super) wnames: VecFcallStr<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rwalk {
        pub(super) wqids: VecQid,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tread {
        pub(super) fid: u32,
        pub(super) offset: u64,
        pub(super) count: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rread<'a> {
        pub(super) data: DataBuf<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Twrite<'a> {
        pub(super) fid: u32,
        pub(super) offset: u64,
        pub(super) data: DataBuf<'a>,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rwrite {
        pub(super) count: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tclunk {
        pub(super) fid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rclunk {}
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Tremove {
        pub(super) fid: u32,
    }
}

Serializer! {
    #[derive(Clone, Debug)]
    pub(super) struct Rremove {}
}

macro_rules! fcall_types {
    ($($name:ident $(<$lt:lifetime>)?),* $(,)?) => {
        #[derive(Clone, Debug)]
        pub(super) enum Fcall<'a> {
            $($name($name $(<$lt>)?),)*
        }

        $(
            impl<'a> From<$name $(<$lt>)?> for Fcall<'a> {
                fn from(v: $name $(<$lt>)?) -> Fcall<'a> {
                    Fcall::$name(v)
                }
            }
        )*

        fn encode_fcall<W: transport::Write>(
            w: &mut W,
            tag: u16,
            fcall: Fcall<'_>,
        ) -> Result<(), transport::WriteError> {
            match fcall {
                $(Fcall::$name(v) => {
                    encode_le(w, FcallType::$name as u8)?;
                    encode_le(w, tag)?;
                    v.encode_to(w)?;
                })*
            }
            Ok(())
        }

        impl<'b> FcallDecoder<'b> {
            fn decode_message(&mut self) -> Result<TaggedFcall<'b>, super::Error> {
                let msg_type = FcallType::from_u8(self.decode_le::<u8>()?);
                let tag = self.decode_le::<u16>()?;
                let fcall = match msg_type {
                    $(Some(FcallType::$name) => Fcall::$name($name::decode_from(self)?),)*
                    None => return Err(super::Error::InvalidResponse),
                };
                Ok(TaggedFcall { tag, fcall })
            }
        }
    };
}

fcall_types! {
    Rlerror,
    Tattach<'a>,
    Rattach,
    Tstatfs,
    Rstatfs,
    Tlopen,
    Rlopen,
    Tlcreate<'a>,
    Rlcreate,
    Tsymlink<'a>,
    Rsymlink,
    Tmknod<'a>,
    Rmknod,
    Trename<'a>,
    Rrename,
    Treadlink,
    Rreadlink<'a>,
    Tgetattr,
    Rgetattr,
    Tsetattr,
    Rsetattr,
    Txattrwalk<'a>,
    Rxattrwalk,
    Txattrcreate<'a>,
    Rxattrcreate,
    Treaddir,
    Rreaddir<'a>,
    Tfsync,
    Rfsync,
    Tlock<'a>,
    Rlock,
    Tgetlock<'a>,
    Rgetlock<'a>,
    Tlink<'a>,
    Rlink,
    Tmkdir<'a>,
    Rmkdir,
    Trenameat<'a>,
    Rrenameat,
    Tunlinkat<'a>,
    Runlinkat,
    Tauth<'a>,
    Rauth,
    Tversion<'a>,
    Rversion<'a>,
    Tflush,
    Rflush,
    Twalk<'a>,
    Rwalk,
    Tread,
    Rread<'a>,
    Twrite<'a>,
    Rwrite,
    Tclunk,
    Rclunk,
    Tremove,
    Rremove,
}

#[derive(Clone, Debug)]
pub(super) struct TaggedFcall<'a> {
    pub(super) tag: u16,
    pub(super) fcall: Fcall<'a>,
}

impl<'a> TaggedFcall<'a> {
    pub(super) fn encode_to_buf(self, buf: &mut Vec<u8>) -> Result<(), transport::WriteError> {
        let TaggedFcall { tag, fcall } = self;

        buf.clear();
        buf.resize(4, 0);

        encode_fcall(buf, tag, fcall)?;

        let size = u32::try_from(buf.len()).map_err(|_| transport::WriteError)?;
        buf[0..4].copy_from_slice(&size.to_le_bytes());

        Ok(())
    }

    pub(super) fn decode(buf: &'a [u8]) -> Result<TaggedFcall<'a>, super::Error> {
        if buf.len() < 7 {
            return Err(super::Error::InvalidResponse);
        }
        let sz = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        if sz != buf.len() {
            return Err(super::Error::InvalidResponse);
        }

        let mut decoder = FcallDecoder { buf: &buf[4..] };
        decoder.decode_message()
    }
}

trait LeWire: Sized + Copy {
    const SIZE: usize;
    fn write_le<W: transport::Write>(self, w: &mut W) -> Result<(), transport::WriteError>;
    fn read_le(buf: &[u8]) -> Option<Self>;
}

macro_rules! impl_le_wire {
    ($(($ty:ty, $zc:ty)),* $(,)?) => {
        $(
            impl LeWire for $ty {
                const SIZE: usize = core::mem::size_of::<$ty>();

                fn write_le<W: transport::Write>(self, w: &mut W) -> Result<(), transport::WriteError> {
                    w.write_all(<$zc>::new(self).as_bytes())
                }

                fn read_le(buf: &[u8]) -> Option<Self> {
                    Some(<$zc>::read_from_bytes(buf).ok()?.get())
                }
            }
        )*
    };
}

impl LeWire for u8 {
    const SIZE: usize = 1;

    fn write_le<W: transport::Write>(self, w: &mut W) -> Result<(), transport::WriteError> {
        w.write_all(&[self])
    }

    fn read_le(buf: &[u8]) -> Option<Self> {
        buf.first().copied()
    }
}

impl_le_wire!(
    (u16, zerocopy::byteorder::little_endian::U16),
    (u32, zerocopy::byteorder::little_endian::U32),
    (u64, zerocopy::byteorder::little_endian::U64),
);

fn encode_le<W: transport::Write>(w: &mut W, v: impl LeWire) -> Result<(), transport::WriteError> {
    v.write_le(w)
}

fn encode_str<W: transport::Write>(
    w: &mut W,
    v: &FcallStr<'_>,
) -> Result<(), transport::WriteError> {
    encode_le(
        w,
        u16::try_from(v.len()).map_err(|_| transport::WriteError)?,
    )?;
    w.write_all(v)
}

fn encode_data_buf<W: transport::Write>(w: &mut W, v: &[u8]) -> Result<(), transport::WriteError> {
    encode_le(
        w,
        u32::try_from(v.len()).map_err(|_| transport::WriteError)?,
    )?;
    w.write_all(v)
}

fn encode_vec_str<W: transport::Write>(
    w: &mut W,
    v: &[FcallStr<'_>],
) -> Result<(), transport::WriteError> {
    encode_le(
        w,
        u16::try_from(v.len()).map_err(|_| transport::WriteError)?,
    )?;
    for s in v {
        encode_str(w, s)?;
    }
    Ok(())
}

fn encode_vec_qid<W: transport::Write>(w: &mut W, v: &[Qid]) -> Result<(), transport::WriteError> {
    encode_le(
        w,
        u16::try_from(v.len()).map_err(|_| transport::WriteError)?,
    )?;
    for q in v {
        q.encode_to(w)?;
    }
    Ok(())
}

struct FcallDecoder<'b> {
    buf: &'b [u8],
}

impl<'b> FcallDecoder<'b> {
    fn decode_str(&mut self) -> Result<FcallStr<'b>, super::Error> {
        let n = self.decode_le::<u16>()? as usize;
        if self.buf.len() >= n {
            let v = FcallStr::Borrowed(&self.buf[..n]);
            self.buf = &self.buf[n..];
            Ok(v)
        } else {
            Err(super::Error::InvalidResponse)
        }
    }

    fn decode_data_buf(&mut self) -> Result<Cow<'b, [u8]>, super::Error> {
        let n = self.decode_le::<u32>()? as usize;
        if self.buf.len() >= n {
            let v = &self.buf[..n];
            self.buf = &self.buf[n..];
            Ok(Cow::from(v))
        } else {
            Err(super::Error::InvalidResponse)
        }
    }

    fn decode_vec_qid(&mut self) -> Result<Vec<Qid>, super::Error> {
        let len = self.decode_le::<u16>()?;
        if usize::from(len) > MAXWELEM {
            return Err(super::Error::InvalidResponse);
        }
        let mut v = Vec::new();
        for _ in 0..len {
            v.push(Qid::decode_from(self)?);
        }
        Ok(v)
    }

    fn decode_vec_str(&mut self) -> Result<Vec<FcallStr<'b>>, super::Error> {
        let len = self.decode_le::<u16>()?;
        if usize::from(len) > MAXWELEM {
            return Err(super::Error::InvalidResponse);
        }
        let mut v = Vec::new();
        for _ in 0..len {
            v.push(self.decode_str()?);
        }
        Ok(v)
    }

    fn decode_le<T: LeWire>(&mut self) -> Result<T, super::Error> {
        if self.buf.len() >= T::SIZE {
            let v = T::read_le(&self.buf[..T::SIZE]).ok_or(super::Error::InvalidResponse)?;
            self.buf = &self.buf[T::SIZE..];
            Ok(v)
        } else {
            Err(super::Error::InvalidResponse)
        }
    }
}
