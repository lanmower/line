use line_common_linux::{KD_GRAPHICS, KD_TEXT, VT_AUTO, VtMode, VtStat, errno::Errno};

use crate::{ShimPlatform, UserPtr, UserPtrMut};

const ACTIVE_VT: u16 = 1;

pub(crate) fn open_qry<Platform: ShimPlatform>(ptr: UserPtrMut<i32>) -> Result<u32, Errno> {
    ptr.write_at_offset::<Platform>(0, i32::from(ACTIVE_VT))
        .ok_or(Errno::EFAULT)?;
    Ok(0)
}

pub(crate) fn get_state<Platform: ShimPlatform>(ptr: UserPtrMut<VtStat>) -> Result<u32, Errno> {
    let st = VtStat {
        v_active: ACTIVE_VT,
        v_signal: 0,
        v_state: 1 << ACTIVE_VT,
    };
    ptr.write_at_offset::<Platform>(0, st)
        .ok_or(Errno::EFAULT)?;
    Ok(0)
}

pub(crate) fn set_mode<Platform: ShimPlatform>(ptr: UserPtr<VtMode>) -> Result<u32, Errno> {
    let _mode = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    Ok(0)
}

pub(crate) fn get_mode<Platform: ShimPlatform>(ptr: UserPtrMut<VtMode>) -> Result<u32, Errno> {
    let mode = VtMode {
        mode: VT_AUTO,
        waitv: 0,
        relsig: 0,
        acqsig: 0,
        frsig: 0,
    };
    ptr.write_at_offset::<Platform>(0, mode)
        .ok_or(Errno::EFAULT)?;
    Ok(0)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "keeps the Result signature of the sibling VT handler set_mode_kd"
)]
pub(crate) fn activate(_vt: i32) -> Result<u32, Errno> {
    Ok(0)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "keeps the Result signature of the sibling VT handler set_mode_kd"
)]
pub(crate) fn wait_active(_vt: i32) -> Result<u32, Errno> {
    Ok(0)
}

pub(crate) fn set_mode_kd(mode: i32) -> Result<u32, Errno> {
    if mode == KD_TEXT || mode == KD_GRAPHICS {
        Ok(0)
    } else {
        Err(Errno::EINVAL)
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "keeps the Result signature of the sibling VT handler set_mode_kd"
)]
pub(crate) fn set_kbmode(_mode: i32) -> Result<u32, Errno> {
    Ok(0)
}
