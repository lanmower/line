use core::net::SocketAddr;

use super::local_ports::LocalPortAllocationError;

#[expect(
    unused_imports,
    reason = "used for doc string links to work out, but not for code"
)]
use super::Network;

use thiserror::Error;

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SocketError {
    #[error("Unsupported protocol {0}")]
    UnsupportedProtocol(u8),
    #[error("Too many open sockets")]
    TooManySockets,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum CloseError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Socket closed with data still pending transmission")]
    DataPending,
}

#[non_exhaustive]
#[derive(Error, Clone, Copy, Debug)]
pub enum ConnectError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Unsupported address {0}")]
    UnsupportedAddress(SocketAddr),
    #[error("Port allocation failed: {0}")]
    PortAllocationFailure(#[from] LocalPortAllocationError),
    #[error("Invalid address")]
    Unaddressable,
    #[error("Connection is still in progress")]
    InProgress,
    #[error("Socket is in an invalid state")]
    InvalidState,
    #[error("Connection timed out")]
    TimedOut,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum LocalAddrError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum RemoteAddrError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Socket is not connected")]
    NotConnected,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum BindError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Unsupported address {0}")]
    UnsupportedAddress(SocketAddr),
    #[error("Port {0} already in use")]
    PortAlreadyInUse(u16),
    #[error("Already bound to an address")]
    AlreadyBound,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ShutdownError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Socket is not connected")]
    NotConnected,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ListenError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Invalid address")]
    InvalidAddress,
    #[error("Socket is in invalid state")]
    InvalidState,
    #[error("No available free ephemeral ports")]
    NoAvailableFreeEphemeralPorts,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum AcceptError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("🙉 Socket is not listening for connections")]
    NotListening,
    #[error("No connections ready to be accepted")]
    NoConnectionsReady,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SendError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Socket is in an invalid state")]
    SocketInInvalidState,
    #[error("Destination address is unaddressable")]
    Unaddressable,
    #[error("Buffer is full")]
    BufferFull,
    #[error("port allocation failed: {0}")]
    PortAllocationFailure(#[from] LocalPortAllocationError),
    #[error("unnecessary destination address provided")]
    UnnecessaryDestinationAddress,
    #[error("destination address required but not provided")]
    DestinationAddressRequired,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ReceiveError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Socket is in an invalid state")]
    SocketInInvalidState,
    #[error("Operation finished")]
    OperationFinished,
}

crate::utilities::macros::repr_enum! {
    #[non_exhaustive]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SocketAsyncError: u32, from_u32 {
        ConnectionRefused = 1,
        ConnectionReset = 2,
        TimedOut = 3,
    }
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SetTcpOptionError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Not a TCP socket")]
    NotTcpSocket,
}
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum GetTcpOptionError {
    #[error("Not a valid open file descriptor")]
    InvalidFd,
    #[error("Not a TCP socket")]
    NotTcpSocket,
}
