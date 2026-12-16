//! Runs the session helper's own template settings file code on this machine.
#![allow(dead_code)]

mod windows {
    use std::ffi::{OsStr, c_void};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

    pub struct ThisPc;

    pub(crate) fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain(Some(0)).collect()
    }

    pub(crate) struct LocalMemory(pub(crate) *mut c_void);

    impl Drop for LocalMemory {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    pub(crate) struct Handle(pub(crate) HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    pub(crate) struct Descriptor {
        pub(crate) memory: LocalMemory,
        pub(crate) size: usize,
    }

    pub(crate) fn descriptor_from_text(text: &str) -> io::Result<Descriptor> {
        let text = wide(OsStr::new(text));
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut size = 0u32;
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor { memory: LocalMemory(descriptor), size: size as usize })
    }

    pub(crate) mod registry {
        pub(crate) fn wide_bytes(value: &str) -> Vec<u8> {
            super::wide(std::ffi::OsStr::new(value))
                .into_iter()
                .flat_map(u16::to_le_bytes)
                .collect()
        }
    }

    #[path = "../../../session-helper/src/windows/privileges.rs"]
    mod privileges;
    #[path = "../../../session-helper/src/windows/restart_moves.rs"]
    mod restart_moves;
    #[path = "../../../session-helper/src/windows/template_hive.rs"]
    mod template_hive;

    pub fn make(hive: &Path) -> Result<Option<String>, String> {
        template_hive::make_template_hive(hive)
    }
}

fn main() {
    let hive = std::env::args().nth(1).expect("the settings file to make");
    println!("  make_template_hive: {:?}", windows::make(std::path::Path::new(&hive)));
}
