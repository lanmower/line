use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::{Any, TypeId};
use core::marker::PhantomData;

use crate::utilities::anymap::AnyCloneSendSync;

use super::errors::{
    ChmodError, ChownError, FileStatusError, MkdirError, OpenError, ReadDirError, ReadError,
    RmdirError, SetTimesError, TruncateError, UnlinkError, WalkError, WriteError,
};
use super::{DirEntry, FileStatus, Mode, OFlags, Timestamp, UserInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeekBehavior {
    NonSeekable,
    ZeroPosition,
    PositionBased,
}

pub(super) mod private {
    pub trait Sealed {}
}

pub trait Backend: private::Sealed + Send + Sync + Any {
    fn root(&self) -> WalkingDirHandle<'_>;

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError>;

    fn owned_dir_at(
        &self,
        dir: WalkingDirHandle<'_>,
        flags: OFlags,
    ) -> Result<DirHandle, OpenError>;

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Option<WalkingDirHandle<'a>>;

    fn open_file_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
        flags: OFlags,
    ) -> Result<Permissioned<FileHandle>, OpenError>;

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError>;

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        Ok(None)
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError>;

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn get_static_backing_data(&self, h: &FileHandle) -> Option<&'static [u8]> {
        None
    }

    fn write(&self, h: &FileHandle, buf: &[u8], offset: usize) -> Result<usize, WriteError>;

    fn truncate(&self, h: &FileHandle, length: usize) -> Result<(), TruncateError>;

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn services_own_writes(&self, path: &str) -> bool {
        false
    }

    fn chmod(&self, h: &FileHandle, mode: Mode) -> Result<(), ChmodError>;

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior;

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError>;

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError>;

    fn create_file_at(
        &self,
        dir: DirHandle,
        name: &str,
        mode: Mode,
    ) -> Result<FileHandle, OpenError>;

    fn mkdir_at(&self, dir: DirHandle, name: &str, mode: Mode) -> Result<DirHandle, MkdirError>;

    fn unlink_at(&self, dir: DirHandle, name: &str) -> Result<(), UnlinkError>;

    fn rmdir_at(&self, dir: DirHandle, name: &str) -> Result<(), RmdirError>;

    fn chmod_at(&self, dir: DirHandle, name: &str, mode: Mode) -> Result<(), ChmodError>;

    fn chown_at(
        &self,
        dir: DirHandle,
        name: &str,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<(), ChownError>;

    fn set_times_at(
        &self,
        dir: DirHandle,
        name: &str,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
    ) -> Result<(), SetTimesError>;
}

pub(crate) trait BackendHandles {
    type WalkingDirHandle<'a>: 'a;
    type FileHandle: Clone + Send + Sync + 'static;
    type DirHandle: Clone + Send + Sync + 'static;
}

pub struct WalkingDirHandle<'a> {
    backend_type: TypeId,
    raw: Box<dyn ErasedWalkingDirHandle + 'a>,
    _invariant: PhantomData<fn(&'a ()) -> &'a ()>,
}

#[derive(Clone)]
pub struct FileHandle {
    raw: Box<dyn AnyCloneSendSync>,
}

#[derive(Clone)]
pub struct DirHandle {
    raw: Box<dyn AnyCloneSendSync>,
}

trait ErasedWalkingDirHandle {
    fn into_raw(self: Box<Self>) -> *mut ();
}

impl<H> ErasedWalkingDirHandle for H {
    fn into_raw(self: Box<Self>) -> *mut () {
        Box::into_raw(self).cast()
    }
}

impl<'a> WalkingDirHandle<'a> {
    pub(super) fn from_typed<B: BackendHandles + 'static>(handle: B::WalkingDirHandle<'a>) -> Self {
        Self {
            backend_type: TypeId::of::<B>(),
            raw: Box::new(handle),
            _invariant: PhantomData,
        }
    }

    pub(super) fn into_typed<B: BackendHandles + 'static>(self) -> B::WalkingDirHandle<'a> {
        assert_eq!(
            self.backend_type,
            TypeId::of::<B>(),
            "backend walking directory handle type mismatch"
        );
        unsafe { *Box::from_raw(self.raw.into_raw().cast::<B::WalkingDirHandle<'a>>()) }
    }
}

impl FileHandle {
    pub(super) fn from_typed<B: BackendHandles>(handle: B::FileHandle) -> Self {
        Self {
            raw: Box::new(handle),
        }
    }

    pub(super) fn get_typed<B: BackendHandles>(&self) -> &B::FileHandle {
        (&*self.raw as &dyn Any)
            .downcast_ref::<B::FileHandle>()
            .expect("backend file handle type mismatch")
    }
}

impl DirHandle {
    pub(super) fn from_typed<B: BackendHandles>(handle: B::DirHandle) -> Self {
        Self {
            raw: Box::new(handle),
        }
    }

    pub(super) fn get_typed<B: BackendHandles>(&self) -> &B::DirHandle {
        (&*self.raw as &dyn Any)
            .downcast_ref::<B::DirHandle>()
            .expect("backend directory handle type mismatch")
    }

    pub(super) fn into_typed<B: BackendHandles>(self) -> B::DirHandle {
        let raw: Box<dyn Any> = self.raw;
        *raw.downcast::<B::DirHandle>()
            .expect("backend directory handle type mismatch")
    }
}

pub struct WalkOutcome<Walking> {
    pub(super) components: Vec<WalkedComponent>,
    pub(super) last: Walking,
    pub(super) stop_reason: WalkStopReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum WalkStopReason {
    CompleteDirectory,
    StoppedAtNonDirectory,
    #[expect(dead_code, reason = "no backend currently returns partial walks")]
    Continue,
}

pub struct Permissioned<H> {
    pub(super) item: H,
    pub(super) permissions: PermissionCheck,
}

#[derive(Clone, Debug)]
#[must_use]
pub(super) enum PermissionCheck {
    ByBackend,
    ByResolver(PermissionInfo),
}

#[derive(Clone, Debug)]
#[must_use]
pub(super) struct WalkedComponent {
    pub(super) permissions: PermissionCheck,
}

#[derive(Clone, Debug)]
pub(super) struct PermissionInfo {
    pub(super) mode: Mode,
    pub(super) owner: UserInfo,
}
