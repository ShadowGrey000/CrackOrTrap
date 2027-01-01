//! The few Windows calls the app needs beyond the standard library.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub enum KnownFolder {
    Desktop,
    Downloads,
}

/// Where the folder really is: OneDrive and folder redirection move it out of the user profile.
pub fn known_folder(folder: KnownFolder) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        #[repr(C)]
        struct Guid(u32, u16, u16, [u8; 8]);
        #[link(name = "shell32")]
        extern "system" {
            fn SHGetKnownFolderPath(
                id: *const Guid,
                flags: u32,
                token: *mut std::ffi::c_void,
                path: *mut *mut u16,
            ) -> i32;
        }
        #[link(name = "ole32")]
        extern "system" {
            fn CoTaskMemFree(ptr: *mut std::ffi::c_void);
        }
        let id = match folder {
            KnownFolder::Desktop => {
                Guid(0xB4BFCC3A, 0xDB2C, 0x424C, [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41])
            }
            KnownFolder::Downloads => {
                Guid(0x374DE290, 0x123F, 0x4565, [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B])
            }
        };
        // SAFETY: on success Windows returns a NUL-terminated UTF-16 string that we own and must
        // free with CoTaskMemFree (also required, and harmless on null, when the call fails).
        let resolved = unsafe {
            let mut raw: *mut u16 = std::ptr::null_mut();
            let status = SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut raw);
            let path = (status == 0 && !raw.is_null()).then(|| {
                let len = (0..).take_while(|i| *raw.add(*i) != 0).count();
                PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(raw, len)))
            });
            CoTaskMemFree(raw.cast());
            path
        };
        if resolved.as_ref().is_some_and(|p| p.is_dir()) {
            return resolved;
        }
    }
    let fallback = PathBuf::from(std::env::var_os("USERPROFILE")?).join(format!("{folder:?}"));
    fallback.is_dir().then_some(fallback)
}

/// Bytes this user can still write to the drive that holds `dir`.
pub fn free_disk_space(dir: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(dir: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> i32;
        }
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut available = 0u64;
        // SAFETY: `wide` is NUL-terminated and outlives the call, `available` is a valid out
        // pointer, and Windows accepts null for the two values that are not wanted.
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, std::ptr::null_mut(), std::ptr::null_mut())
        };
        (ok != 0).then_some(available)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        None
    }
}

/// Hide every window of the calling thread.
pub fn hide_windows() {
    #[cfg(windows)]
    {
        type Hwnd = *mut std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThreadId() -> u32;
        }
        #[link(name = "user32")]
        extern "system" {
            fn EnumThreadWindows(thread: u32, each: extern "system" fn(Hwnd, isize) -> i32, data: isize) -> i32;
            fn ShowWindow(window: Hwnd, command: i32) -> i32;
        }
        extern "system" fn hide(window: Hwnd, _: isize) -> i32 {
            // SAFETY: Windows just passed this handle in, and it belongs to this thread. 0 is SW_HIDE.
            unsafe { ShowWindow(window, 0) };
            1
        }
        // SAFETY: the callback matches the signature Windows expects and uses no data.
        unsafe {
            EnumThreadWindows(GetCurrentThreadId(), hide, 0);
        }
    }
}

/// Play the Windows notification sound, or the warning sound.
pub fn play_sound(warning: bool) {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBeep(kind: u32) -> i32;
        }
        // SAFETY: MessageBeep takes a plain number and accepts every value.
        unsafe {
            MessageBeep(if warning { 0x30 } else { 0x40 });
        }
    }
    #[cfg(not(windows))]
    let _ = warning;
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_answers_for_folders_and_disk_space() {
        assert!(known_folder(KnownFolder::Downloads).is_none_or(|p| p.is_dir()));
        assert!(free_disk_space(&std::env::temp_dir()).is_some_and(|b| b > 0));
        assert_eq!(free_disk_space(Path::new(r"C:\no\such\folder")), None);
    }
}
