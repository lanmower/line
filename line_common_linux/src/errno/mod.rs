// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Error handling. See [`Errno`].

#![expect(
    clippy::match_same_arms,
    reason = "in this one module, we want to make sure we do the necessary repeat, just to keep consistency; \
              thus we don't want clippy to complain about this here"
)]
// Funnily, we can't use `expect` here, and must use `allow`: this may be a Rust bug with how it
// handles the `expect` lint for these imports. Anyways, we don't expect this one to go away, so
// perfectly fine to `allow` in this module.
#![allow(
    clippy::wildcard_imports,
    reason = "in this one module, we want to pull in all the constants, rather than manually list them"
)]

use thiserror::Error;

mod generated;

/// Linux error numbers
///
/// This is a transparent wrapper around Linux error numbers (i.e., `i32`s) intended
/// to provide some type safety by expecting explicit conversions to/from `i32`s.
#[derive(PartialEq, Eq, Clone, Copy, Error)]
pub struct Errno {
    value: core::num::NonZeroU8,
}

impl From<Errno> for i32 {
    fn from(e: Errno) -> Self {
        e.value.get().into()
    }
}

impl core::fmt::Display for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl core::fmt::Debug for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Errno({} = {})", self.value.get(), self.as_str())
    }
}

impl Errno {
    /// Provide the negative integer representation of the error
    ///
    /// ```
    /// # use line_common_linux::errno::Errno;
    /// assert_eq!(-1, Errno::EPERM.as_neg());
    /// // Direct conversion to i32 will give the positive variant
    /// assert_eq!(1, Errno::EPERM.into());
    /// ```
    pub fn as_neg(self) -> i32 {
        -i32::from(self)
    }

    /// (Private-only) Helper function that makes the associated constants on [`Errno`] significantly more
    /// readable. Not intended to be used outside this crate, or even this module.
    const fn from_const(v: u8) -> Self {
        Self {
            value: core::num::NonZeroU8::new(v).unwrap(),
        }
    }
}

/// Errors when converting to an [`Errno`]
#[derive(Error, Debug)]
pub enum ErrnoConversionError {
    #[error("Expected positive error number")]
    ExpectedPositive,
    #[error("Error number cannot be zero")]
    ExpectedNonZero,
    #[error("Error number is unexpectedly large")]
    ExpectedSmallEnough,
}

impl TryFrom<i32> for Errno {
    type Error = ErrnoConversionError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        let value: u32 = value
            .try_into()
            .or(Err(ErrnoConversionError::ExpectedPositive))?;
        Self::try_from(value)
    }
}
impl TryFrom<u32> for Errno {
    type Error = ErrnoConversionError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        let value: u8 = value
            .try_into()
            .or(Err(ErrnoConversionError::ExpectedSmallEnough))?;
        Self::try_from(value)
    }
}
impl TryFrom<u8> for Errno {
    type Error = ErrnoConversionError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        let value =
            core::num::NonZeroU8::new(value).ok_or(ErrnoConversionError::ExpectedNonZero)?;
        if value.get() <= Self::MAX.value.get() {
            Ok(Self { value })
        } else {
            Err(ErrnoConversionError::ExpectedSmallEnough)
        }
    }
}

impl From<line::fs::errors::PathError> for Errno {
    fn from(value: line::fs::errors::PathError) -> Self {
        match value {
            line::fs::errors::PathError::NoSuchFileOrDirectory => Errno::ENOENT,
            line::fs::errors::PathError::NoSearchPerms { .. } => Errno::EACCES,
            line::fs::errors::PathError::InvalidPathname => Errno::EINVAL,
            line::fs::errors::PathError::MissingComponent => Errno::ENOENT,
            line::fs::errors::PathError::ComponentNotADirectory => Errno::ENOTDIR,
            line::fs::errors::PathError::TooManySymlinkHops => Errno::ELOOP,
        }
    }
}

impl From<line::fs::errors::OpenError> for Errno {
    fn from(value: line::fs::errors::OpenError) -> Self {
        match value {
            line::fs::errors::OpenError::AccessNotAllowed => Errno::EACCES,
            line::fs::errors::OpenError::NoWritePerms => Errno::EACCES,
            line::fs::errors::OpenError::PathError(path_error) => path_error.into(),
            line::fs::errors::OpenError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::OpenError::AlreadyExists => Errno::EEXIST,
            line::fs::errors::OpenError::Io => Errno::EIO,
            line::fs::errors::OpenError::TruncateError(truncate_error) => truncate_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::UnlinkError> for Errno {
    fn from(value: line::fs::errors::UnlinkError) -> Self {
        match value {
            line::fs::errors::UnlinkError::NoWritePerms => Errno::EACCES,
            line::fs::errors::UnlinkError::IsADirectory => Errno::EISDIR,
            line::fs::errors::UnlinkError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::UnlinkError::Io => Errno::EIO,
            line::fs::errors::UnlinkError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::RenameError> for Errno {
    fn from(value: line::fs::errors::RenameError) -> Self {
        match value {
            line::fs::errors::RenameError::NoWritePerms => Errno::EACCES,
            line::fs::errors::RenameError::IsADirectory => Errno::EISDIR,
            line::fs::errors::RenameError::DestinationIsADirectory => Errno::EISDIR,
            line::fs::errors::RenameError::CrossDevice => Errno::EXDEV,
            line::fs::errors::RenameError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::RenameError::Io => Errno::EIO,
            line::fs::errors::RenameError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::LinkError> for Errno {
    fn from(value: line::fs::errors::LinkError) -> Self {
        match value {
            line::fs::errors::LinkError::NoWritePerms => Errno::EACCES,
            // Matches real Linux `link(2)`: hard-linking a directory is `EPERM`, not `EISDIR`.
            line::fs::errors::LinkError::IsADirectory => Errno::EPERM,
            line::fs::errors::LinkError::AlreadyExists => Errno::EEXIST,
            line::fs::errors::LinkError::CrossDevice => Errno::EXDEV,
            line::fs::errors::LinkError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::LinkError::Io => Errno::EIO,
            line::fs::errors::LinkError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::SymlinkError> for Errno {
    fn from(value: line::fs::errors::SymlinkError) -> Self {
        match value {
            line::fs::errors::SymlinkError::NoWritePerms => Errno::EACCES,
            line::fs::errors::SymlinkError::AlreadyExists => Errno::EEXIST,
            line::fs::errors::SymlinkError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::SymlinkError::Io => Errno::EIO,
            line::fs::errors::SymlinkError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::ReadLinkError> for Errno {
    fn from(value: line::fs::errors::ReadLinkError) -> Self {
        match value {
            line::fs::errors::ReadLinkError::NotASymlink => Errno::EINVAL,
            line::fs::errors::ReadLinkError::Io => Errno::EIO,
            line::fs::errors::ReadLinkError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::RmdirError> for Errno {
    fn from(value: line::fs::errors::RmdirError) -> Self {
        match value {
            line::fs::errors::RmdirError::NoWritePerms => Errno::EACCES,
            line::fs::errors::RmdirError::Busy => Errno::EBUSY,
            line::fs::errors::RmdirError::NotEmpty => Errno::ENOTEMPTY,
            line::fs::errors::RmdirError::NotADirectory => Errno::ENOTDIR,
            line::fs::errors::RmdirError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::RmdirError::Io => Errno::EIO,
            line::fs::errors::RmdirError::PathError(path_error) => path_error.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::ChmodError> for Errno {
    fn from(value: line::fs::errors::ChmodError) -> Self {
        match value {
            line::fs::errors::ChmodError::NotTheOwner => Errno::EPERM,
            line::fs::errors::ChmodError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::ChmodError::Io => Errno::EIO,
            line::fs::errors::ChmodError::PathError(path_error) => path_error.into(),
            _ => Errno::EIO,
        }
    }
}

impl From<line::fs::errors::ChownError> for Errno {
    fn from(value: line::fs::errors::ChownError) -> Self {
        match value {
            line::fs::errors::ChownError::NotTheOwner => Errno::EPERM,
            line::fs::errors::ChownError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::ChownError::Io => Errno::EIO,
            line::fs::errors::ChownError::PathError(path_error) => path_error.into(),
            _ => Errno::EIO,
        }
    }
}

impl From<line::fs::errors::SetTimesError> for Errno {
    fn from(value: line::fs::errors::SetTimesError) -> Self {
        match value {
            line::fs::errors::SetTimesError::NotPermitted => Errno::EPERM,
            line::fs::errors::SetTimesError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::SetTimesError::Io => Errno::EIO,
            line::fs::errors::SetTimesError::PathError(path_error) => path_error.into(),
            _ => Errno::EIO,
        }
    }
}

impl From<line::fs::errors::CloseError> for Errno {
    fn from(value: line::fs::errors::CloseError) -> Self {
        #[expect(clippy::match_single_binding)]
        match value {
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::CloseError> for Errno {
    fn from(value: line::net::errors::CloseError) -> Self {
        match value {
            line::net::errors::CloseError::InvalidFd => Errno::EBADF,
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::ReadError> for Errno {
    fn from(value: line::fs::errors::ReadError) -> Self {
        match value {
            line::fs::errors::ReadError::ClosedFd => Errno::EBADF,
            line::fs::errors::ReadError::NotAFile => Errno::EISDIR,
            line::fs::errors::ReadError::NotForReading => Errno::EBADF,
            line::fs::errors::ReadError::Io => Errno::EIO,
            _ => Errno::EIO,
        }
    }
}

impl From<line::fs::errors::WriteError> for Errno {
    fn from(value: line::fs::errors::WriteError) -> Self {
        match value {
            line::fs::errors::WriteError::ClosedFd => Errno::EBADF,
            line::fs::errors::WriteError::NotAFile => Errno::EISDIR,
            line::fs::errors::WriteError::NotForWriting => Errno::EBADF,
            line::fs::errors::WriteError::PermissionDenied => Errno::EPERM,
            line::fs::errors::WriteError::FileTooLarge => Errno::EFBIG,
            line::fs::errors::WriteError::Io => Errno::EIO,
            _ => Errno::EIO,
        }
    }
}

impl From<line::fs::errors::SeekError> for Errno {
    fn from(value: line::fs::errors::SeekError) -> Self {
        match value {
            line::fs::errors::SeekError::NotAFile
            | line::fs::errors::SeekError::ClosedFd
            | line::fs::errors::SeekError::PathOnlyFd => Errno::EBADF,
            line::fs::errors::SeekError::InvalidOffset => Errno::EINVAL,
            line::fs::errors::SeekError::NonSeekable => Errno::ESPIPE,
            line::fs::errors::SeekError::Io => Errno::EIO,
            _ => unimplemented!(),
        }
    }
}

impl From<line::fs::errors::MkdirError> for Errno {
    fn from(value: line::fs::errors::MkdirError) -> Self {
        match value {
            line::fs::errors::MkdirError::PathError(path_error) => path_error.into(),
            line::fs::errors::MkdirError::AlreadyExists => Errno::EEXIST,
            line::fs::errors::MkdirError::ReadOnlyFileSystem => Errno::EROFS,
            line::fs::errors::MkdirError::NoWritePerms => Errno::EACCES,
            line::fs::errors::MkdirError::Io => Errno::EIO,
            _ => unimplemented!(),
        }
    }
}

impl From<line::platform::page_mgmt::AllocationError> for Errno {
    fn from(value: line::platform::page_mgmt::AllocationError) -> Self {
        match value {
            line::platform::page_mgmt::AllocationError::Unaligned
            | line::platform::page_mgmt::AllocationError::AboveMaxAddress => Errno::EINVAL,
            line::platform::page_mgmt::AllocationError::BelowMinAddress => Errno::EPERM,
            line::platform::page_mgmt::AllocationError::OutOfMemory
            | line::platform::page_mgmt::AllocationError::AddressPartiallyInUse
            | line::platform::page_mgmt::AllocationError::AddressInUseByPlatform => Errno::ENOMEM,
            line::platform::page_mgmt::AllocationError::AddressInUse => Errno::EEXIST,
            _ => unimplemented!(),
        }
    }
}

impl From<line::platform::page_mgmt::DeallocationError> for Errno {
    fn from(value: line::platform::page_mgmt::DeallocationError) -> Self {
        match value {
            line::platform::page_mgmt::DeallocationError::Unaligned => Errno::EINVAL,
            line::platform::page_mgmt::DeallocationError::AlreadyUnallocated => Errno::ENOMEM,
            _ => unimplemented!(),
        }
    }
}

impl From<line::mm::linux::VmemUnmapError> for Errno {
    fn from(value: line::mm::linux::VmemUnmapError) -> Self {
        match value {
            line::mm::linux::VmemUnmapError::UnAligned => Errno::EINVAL,
            line::mm::linux::VmemUnmapError::UnmapError(e) => e.into(),
        }
    }
}

impl From<line::mm::linux::VmemResetError> for Errno {
    fn from(value: line::mm::linux::VmemResetError) -> Self {
        match value {
            line::mm::linux::VmemResetError::UnAligned => Errno::EINVAL,
            line::mm::linux::VmemResetError::AlreadyUnallocated => Errno::ENOMEM,
            line::mm::linux::VmemResetError::FileBacked => Errno::EINVAL,
        }
    }
}

impl From<line::mm::linux::MappingError> for Errno {
    fn from(value: line::mm::linux::MappingError) -> Self {
        match value {
            line::mm::linux::MappingError::UnAligned => Errno::EINVAL,
            line::mm::linux::MappingError::OutOfMemory => Errno::ENOMEM,
            line::mm::linux::MappingError::BadFD(_) => Errno::EBADF,
            line::mm::linux::MappingError::NotAFile => Errno::EISDIR,
            line::mm::linux::MappingError::NotForReading => Errno::EACCES,
            line::mm::linux::MappingError::Io => Errno::EIO,
            line::mm::linux::MappingError::MapError(e) => e.into(),
            _ => unimplemented!(),
        }
    }
}

impl From<line::platform::page_mgmt::RemapError> for Errno {
    fn from(value: line::platform::page_mgmt::RemapError) -> Self {
        match value {
            line::platform::page_mgmt::RemapError::Unaligned
            | line::platform::page_mgmt::RemapError::Overlapping => Errno::EINVAL,
            line::platform::page_mgmt::RemapError::AlreadyAllocated
            | line::platform::page_mgmt::RemapError::AlreadyUnallocated => Errno::EFAULT,
            line::platform::page_mgmt::RemapError::OutOfMemory => Errno::ENOMEM,
            _ => unimplemented!(),
        }
    }
}

impl From<line::platform::page_mgmt::PermissionUpdateError> for Errno {
    fn from(value: line::platform::page_mgmt::PermissionUpdateError) -> Self {
        match value {
            line::platform::page_mgmt::PermissionUpdateError::Unaligned => Errno::EINVAL,
            line::platform::page_mgmt::PermissionUpdateError::Unallocated => Errno::ENOMEM,
            line::platform::page_mgmt::PermissionUpdateError::Denied => Errno::EACCES,
            line::platform::page_mgmt::PermissionUpdateError::OutOfMemory => Errno::ENOMEM,
            _ => unimplemented!(),
        }
    }
}

impl From<line::mm::linux::VmemProtectError> for Errno {
    fn from(value: line::mm::linux::VmemProtectError) -> Self {
        match value {
            line::mm::linux::VmemProtectError::UnAligned(_) => Errno::EINVAL,
            line::mm::linux::VmemProtectError::InvalidRange(_) => Errno::ENOMEM,
            line::mm::linux::VmemProtectError::NoAccess { .. } => Errno::EACCES,
            line::mm::linux::VmemProtectError::ProtectError(e) => e.into(),
        }
    }
}

impl From<line::path::ConversionError> for Errno {
    fn from(value: line::path::ConversionError) -> Self {
        match value {
            line::path::ConversionError::FailedToConvertTo(_) => Errno::EINVAL,
        }
    }
}

impl From<line::fs::errors::FileStatusError> for Errno {
    fn from(value: line::fs::errors::FileStatusError) -> Self {
        match value {
            line::fs::errors::FileStatusError::PathError(path_error) => path_error.into(),
            line::fs::errors::FileStatusError::ClosedFd => Errno::EBADF,
            line::fs::errors::FileStatusError::Io => Errno::EIO,
            _ => Errno::EIO,
        }
    }
}

impl From<line::net::errors::SocketError> for Errno {
    fn from(value: line::net::errors::SocketError) -> Self {
        match value {
            line::net::errors::SocketError::UnsupportedProtocol(_) => Errno::EPROTONOSUPPORT,
            // `socket(2)` reports a socket table with no room left as "out of file descriptors",
            // never as a crash: the caller is the one that has to cope, and a panic here takes
            // down every process of the session at once (three guest processes died here in
            // chrD97, each taking its listening ports with it).
            line::net::errors::SocketError::TooManySockets => Errno::EMFILE,
            _ => Errno::EMFILE,
        }
    }
}

impl From<line::net::errors::AcceptError> for Errno {
    fn from(value: line::net::errors::AcceptError) -> Self {
        match value {
            line::net::errors::AcceptError::InvalidFd => Errno::EBADF,
            line::net::errors::AcceptError::NotListening => Errno::ENOTCONN,
            line::net::errors::AcceptError::NoConnectionsReady => Errno::EAGAIN,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::BindError> for Errno {
    fn from(value: line::net::errors::BindError) -> Self {
        match value {
            line::net::errors::BindError::InvalidFd => Errno::EBADF,
            line::net::errors::BindError::UnsupportedAddress(_) => Errno::EAFNOSUPPORT,
            line::net::errors::BindError::PortAlreadyInUse(_) => Errno::EADDRINUSE,
            line::net::errors::BindError::AlreadyBound => Errno::EINVAL,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::ConnectError> for Errno {
    fn from(value: line::net::errors::ConnectError) -> Self {
        match value {
            line::net::errors::ConnectError::InvalidFd => Errno::EBADF,
            line::net::errors::ConnectError::UnsupportedAddress(_) => Errno::EAFNOSUPPORT,
            line::net::errors::ConnectError::PortAllocationFailure(_) => Errno::EADDRINUSE,
            line::net::errors::ConnectError::Unaddressable => Errno::ECONNREFUSED,
            line::net::errors::ConnectError::InProgress => Errno::EINPROGRESS,
            line::net::errors::ConnectError::InvalidState => Errno::ECONNREFUSED,
            line::net::errors::ConnectError::TimedOut => Errno::ETIMEDOUT,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::SocketAsyncError> for Errno {
    fn from(value: line::net::errors::SocketAsyncError) -> Self {
        match value {
            line::net::errors::SocketAsyncError::ConnectionRefused => Errno::ECONNREFUSED,
            line::net::errors::SocketAsyncError::ConnectionReset => Errno::ECONNRESET,
            line::net::errors::SocketAsyncError::TimedOut => Errno::ETIMEDOUT,
            _ => unimplemented!(),
        }
    }
}

impl TryFrom<Errno> for line::net::errors::SocketAsyncError {
    type Error = Errno;

    fn try_from(value: Errno) -> Result<Self, Self::Error> {
        match value {
            Errno::ECONNREFUSED => Ok(line::net::errors::SocketAsyncError::ConnectionRefused),
            Errno::ECONNRESET => Ok(line::net::errors::SocketAsyncError::ConnectionReset),
            Errno::ETIMEDOUT => Ok(line::net::errors::SocketAsyncError::TimedOut),
            _ => Err(value),
        }
    }
}

impl From<line::net::errors::LocalAddrError> for Errno {
    fn from(value: line::net::errors::LocalAddrError) -> Self {
        match value {
            line::net::errors::LocalAddrError::InvalidFd => Errno::EBADF,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::RemoteAddrError> for Errno {
    fn from(value: line::net::errors::RemoteAddrError) -> Self {
        match value {
            line::net::errors::RemoteAddrError::InvalidFd => Errno::EBADF,
            line::net::errors::RemoteAddrError::NotConnected => Errno::ENOTCONN,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::ShutdownError> for Errno {
    fn from(value: line::net::errors::ShutdownError) -> Self {
        match value {
            line::net::errors::ShutdownError::InvalidFd => Errno::EBADF,
            // Real Linux `shutdown(2)` reports ENOTCONN for a socket that is not connected --
            // the errno a caller can actually act on, unlike a blanket EOPNOTSUPP.
            line::net::errors::ShutdownError::NotConnected => Errno::ENOTCONN,

            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::ListenError> for Errno {
    fn from(value: line::net::errors::ListenError) -> Self {
        match value {
            line::net::errors::ListenError::InvalidFd => Errno::EBADF,
            line::net::errors::ListenError::InvalidAddress => Errno::EINVAL,
            line::net::errors::ListenError::InvalidState => Errno::EINVAL,
            line::net::errors::ListenError::NoAvailableFreeEphemeralPorts => Errno::ENOSPC,

            _ => unimplemented!(),
        }
    }
}

impl From<line::net::local_ports::LocalPortAllocationError> for Errno {
    fn from(value: line::net::local_ports::LocalPortAllocationError) -> Self {
        match value {
            line::net::local_ports::LocalPortAllocationError::AlreadyInUse(_) => Errno::EADDRINUSE,
            line::net::local_ports::LocalPortAllocationError::NoAvailableFreePorts => Errno::EAGAIN,
        }
    }
}

impl From<line::net::errors::SendError> for Errno {
    fn from(value: line::net::errors::SendError) -> Self {
        match value {
            line::net::errors::SendError::InvalidFd => Errno::EBADF,
            line::net::errors::SendError::SocketInInvalidState => Errno::EPIPE,
            line::net::errors::SendError::Unaddressable => Errno::EINVAL,
            line::net::errors::SendError::BufferFull => Errno::EAGAIN,
            line::net::errors::SendError::PortAllocationFailure(e) => e.into(),
            line::net::errors::SendError::UnnecessaryDestinationAddress => Errno::EISCONN,
            line::net::errors::SendError::DestinationAddressRequired => Errno::EDESTADDRREQ,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::socket_channel::ChannelWriteError> for Errno {
    fn from(value: line::net::socket_channel::ChannelWriteError) -> Self {
        match value {
            line::net::socket_channel::ChannelWriteError::WriteShutdown
            | line::net::socket_channel::ChannelWriteError::NotConnected
            | line::net::socket_channel::ChannelWriteError::ConnectionClosed => Errno::EPIPE,
            line::net::socket_channel::ChannelWriteError::Unaddressable => Errno::EINVAL,
            line::net::socket_channel::ChannelWriteError::BufferFull => Errno::EAGAIN,
            line::net::socket_channel::ChannelWriteError::DestinationAddressRequired => {
                Errno::EDESTADDRREQ
            }
        }
    }
}

impl From<line::net::errors::ReceiveError> for Errno {
    fn from(value: line::net::errors::ReceiveError) -> Self {
        match value {
            line::net::errors::ReceiveError::InvalidFd => Errno::EBADF,
            line::net::errors::ReceiveError::SocketInInvalidState => Errno::EAGAIN,
            line::net::errors::ReceiveError::OperationFinished => Errno::ESHUTDOWN,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::SetTcpOptionError> for Errno {
    fn from(value: line::net::errors::SetTcpOptionError) -> Self {
        match value {
            line::net::errors::SetTcpOptionError::InvalidFd => Errno::EBADF,
            line::net::errors::SetTcpOptionError::NotTcpSocket => Errno::ENOPROTOOPT,
            _ => unimplemented!(),
        }
    }
}

impl From<line::net::errors::GetTcpOptionError> for Errno {
    fn from(value: line::net::errors::GetTcpOptionError) -> Self {
        match value {
            line::net::errors::GetTcpOptionError::InvalidFd => Errno::EBADF,
            line::net::errors::GetTcpOptionError::NotTcpSocket => Errno::ENOPROTOOPT,
            _ => unimplemented!(),
        }
    }
}

impl<E> From<line::event::polling::TryOpError<E>> for Errno
where
    E: Into<Errno>,
{
    fn from(value: line::event::polling::TryOpError<E>) -> Self {
        match value {
            line::event::polling::TryOpError::TryAgain => Errno::EAGAIN,
            line::event::polling::TryOpError::WaitError(e) => match e {
                line::event::wait::WaitError::Interrupted => Errno::EINTR,
                line::event::wait::WaitError::TimedOut => Errno::ETIMEDOUT,
            },
            line::event::polling::TryOpError::Other(e) => e.into(),
        }
    }
}

impl From<line::fs::errors::ReadDirError> for Errno {
    fn from(value: line::fs::errors::ReadDirError) -> Self {
        match value {
            line::fs::errors::ReadDirError::NotADirectory => Errno::ENOTDIR,
            line::fs::errors::ReadDirError::PathOnlyFd => Errno::EBADF,
            _ => unimplemented!(),
        }
    }
}

impl From<line::sync::futex::FutexError> for Errno {
    fn from(value: line::sync::futex::FutexError) -> Self {
        match value {
            line::sync::futex::FutexError::NotAligned => Errno::EINVAL,
            line::sync::futex::FutexError::ImmediatelyWokenBecauseValueMismatch => Errno::EAGAIN,
            line::sync::futex::FutexError::WaitError(e) => match e {
                line::event::wait::WaitError::Interrupted => Errno::EINTR,
                line::event::wait::WaitError::TimedOut => Errno::ETIMEDOUT,
            },
            line::sync::futex::FutexError::Fault => Errno::EFAULT,
        }
    }
}

impl From<line::pipes::errors::ReadError> for Errno {
    fn from(value: line::pipes::errors::ReadError) -> Self {
        match value {
            line::pipes::errors::ReadError::ClosedFd => Errno::EBADF,
            line::pipes::errors::ReadError::NotForReading => Errno::EBADF,
            line::pipes::errors::ReadError::WouldBlock => Errno::EWOULDBLOCK,
            line::pipes::errors::ReadError::WaitError(e) => match e {
                line::event::wait::WaitError::Interrupted => Errno::EINTR,
                line::event::wait::WaitError::TimedOut => Errno::ETIMEDOUT,
            },
            _ => todo!(),
        }
    }
}

impl From<line::pipes::errors::WriteError> for Errno {
    fn from(value: line::pipes::errors::WriteError) -> Self {
        match value {
            line::pipes::errors::WriteError::ClosedFd => Errno::EBADF,
            line::pipes::errors::WriteError::ReadEndClosed => Errno::EPIPE,
            line::pipes::errors::WriteError::NotForWriting => Errno::EBADF,
            line::pipes::errors::WriteError::WouldBlock => Errno::EWOULDBLOCK,
            line::pipes::errors::WriteError::WaitError(e) => match e {
                line::event::wait::WaitError::Interrupted => Errno::EINTR,
                line::event::wait::WaitError::TimedOut => Errno::ETIMEDOUT,
            },
            _ => todo!(),
        }
    }
}

impl From<line::pipes::errors::CloseError> for Errno {
    fn from(_value: line::pipes::errors::CloseError) -> Self {
        todo!()
    }
}

impl From<line::pipes::errors::ClosedError> for Errno {
    fn from(value: line::pipes::errors::ClosedError) -> Self {
        match value {
            line::pipes::errors::ClosedError::ClosedFd => Errno::EBADF,
        }
    }
}

impl From<line::fs::errors::TruncateError> for Errno {
    fn from(value: line::fs::errors::TruncateError) -> Self {
        match value {
            line::fs::errors::TruncateError::IsDirectory => Errno::EISDIR,
            line::fs::errors::TruncateError::NotForWriting => Errno::EACCES,
            line::fs::errors::TruncateError::IsTerminalDevice => Errno::EINVAL,
            line::fs::errors::TruncateError::ClosedFd
            | line::fs::errors::TruncateError::PathOnlyFd => Errno::EBADF,
            line::fs::errors::TruncateError::FileTooLarge => Errno::EFBIG,
            line::fs::errors::TruncateError::Io => Errno::EIO,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl From<line::platform::ArchSpecificError> for Errno {
    fn from(value: line::platform::ArchSpecificError) -> Self {
        match value {
            line::platform::ArchSpecificError::RegisterUnsupported => {
                // Reaching here means that a shim is attempting to easily run on a platform that
                // fully disallows it. There is no reasonable handling here, so we panic.
                // XXX: should this be ENOSYS or EINVAL?
                unimplemented!()
            }
            line::platform::ArchSpecificError::RegisterReserved => Errno::EINVAL,
            line::platform::ArchSpecificError::RegisterUnpermittedValue => Errno::EPERM,
            _ => unimplemented!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_error_truncate_error_is_directory_maps_to_eisdir_instead_of_panicking() {
        // Regression test: `From<OpenError> for Errno` used to fall through to
        // `unimplemented!()` for `OpenError::TruncateError`, so `open(dir_path, O_TRUNC, ...)`
        // crashed the runner instead of returning EISDIR.
        let err: Errno = line::fs::errors::OpenError::TruncateError(
            line::fs::errors::TruncateError::IsDirectory,
        )
        .into();
        assert_eq!(err, Errno::EISDIR);
    }

    #[test]
    fn mapping_error_io_maps_to_eio_instead_of_panicking() {
        // Regression test: `From<MappingError> for Errno` used to fall through to
        // `unimplemented!()` for any read failure other than EBADF/EISDIR/EACCES surfacing
        // during the mmap CoW-fallback memcpy path (e.g. a genuine EIO from the backing
        // filesystem), crashing the runner instead of returning EIO.
        let err: Errno = line::mm::linux::MappingError::Io.into();
        assert_eq!(err, Errno::EIO);
    }
}
