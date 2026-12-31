use crate::platform::{from_wide_ptr, wide_null};
use windows_sys::Win32::Foundation::{
    SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcceptSecurityContext, AcquireCredentialsHandleW, CompleteAuthToken, DeleteSecurityContext,
    FreeContextBuffer, FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY,
    ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW, QueryContextAttributesW, SECPKG_ATTR_NAMES,
    SECPKG_CRED_INBOUND, SECPKG_CRED_OUTBOUND, SecBuffer, SecBufferDesc, SecPkgContext_NamesW,
    SECBUFFER_TOKEN, SECBUFFER_VERSION,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

const SECURITY_NATIVE_DREP: u32 = 0x10;
const ASC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;

struct CredGuard(SecHandle);
impl Drop for CredGuard {
    fn drop(&mut self) {
        unsafe {
            FreeCredentialsHandle(&self.0);
        }
    }
}

struct CtxGuard(SecHandle);
impl Drop for CtxGuard {
    fn drop(&mut self) {
        unsafe {
            DeleteSecurityContext(&self.0);
        }
    }
}

pub struct SspiServerContext {
    cred: CredGuard,
    ctx: Option<CtxGuard>,
}

impl SspiServerContext {
    pub fn new() -> Result<Self, String> {
        let pkg = wide_null("Negotiate");
        let mut cred: SecHandle = unsafe { std::mem::zeroed() };
        let status = unsafe {
            AcquireCredentialsHandleW(
                std::ptr::null(),
                pkg.as_ptr(),
                SECPKG_CRED_INBOUND,
                std::ptr::null(),
                std::ptr::null(),
                None,
                std::ptr::null(),
                &mut cred,
                std::ptr::null_mut(),
            )
        };
        if status != SEC_E_OK {
            return Err(format!("AcquireCredentialsHandleW(inbound) failed: 0x{status:08X}"));
        }
        Ok(Self {
            cred: CredGuard(cred),
            ctx: None,
        })
    }

    /// Processes a client Negotiate token. Returns `(out_token, is_complete, username)`.
    pub fn step(&mut self, in_token: &[u8]) -> Result<(Vec<u8>, bool, Option<String>), String> {
        let mut in_buf = SecBuffer {
            cbBuffer: in_token.len() as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: in_token.as_ptr() as *mut _,
        };
        let in_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut in_buf,
        };
        let mut out_buf = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        let mut out_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut out_buf,
        };

        let mut new_ctx: SecHandle = self
            .ctx
            .as_ref()
            .map(|c| c.0)
            .unwrap_or_else(|| unsafe { std::mem::zeroed() });
        let ctx_in_ptr = self.ctx.as_ref().map_or(std::ptr::null(), |c| &c.0);
        let mut attrs = 0u32;

        let status = unsafe {
            AcceptSecurityContext(
                &self.cred.0,
                ctx_in_ptr,
                &in_desc,
                ASC_REQ_ALLOCATE_MEMORY,
                SECURITY_NATIVE_DREP,
                &mut new_ctx,
                &mut out_desc,
                &mut attrs,
                std::ptr::null_mut(),
            )
        };

        if self.ctx.is_none() {
            self.ctx = Some(CtxGuard(new_ctx));
        }

        let out_bytes = unsafe {
            if !out_buf.pvBuffer.is_null() && out_buf.cbBuffer > 0 {
                let s = std::slice::from_raw_parts(
                    out_buf.pvBuffer as *const u8,
                    out_buf.cbBuffer as usize,
                )
                .to_vec();
                FreeContextBuffer(out_buf.pvBuffer);
                s
            } else {
                Vec::new()
            }
        };

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            unsafe {
                CompleteAuthToken(&new_ctx, &out_desc);
            }
        }

        if status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED {
            let mut names: SecPkgContext_NamesW = unsafe { std::mem::zeroed() };
            let q = unsafe {
                QueryContextAttributesW(
                    &new_ctx,
                    SECPKG_ATTR_NAMES,
                    (&mut names as *mut SecPkgContext_NamesW).cast(),
                )
            };
            let username = if q == SEC_E_OK && !names.sUserName.is_null() {
                let raw = unsafe { from_wide_ptr(names.sUserName) };
                unsafe {
                    FreeContextBuffer(names.sUserName.cast());
                }
                let short = raw
                    .rsplit_once('\\')
                    .map(|(_, u)| u.to_string())
                    .unwrap_or(raw);
                Some(short)
            } else {
                None
            };
            return Ok((out_bytes, true, username));
        }

        if status == SEC_I_CONTINUE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            return Ok((out_bytes, false, None));
        }

        Err(format!("AcceptSecurityContext failed: 0x{status:08X}"))
    }
}

pub struct SspiClientContext {
    cred: CredGuard,
    ctx: Option<CtxGuard>,
    target: Vec<u16>,
}

impl SspiClientContext {
    pub fn new(host: &str) -> Result<Self, String> {
        let pkg = wide_null("Negotiate");
        let mut cred: SecHandle = unsafe { std::mem::zeroed() };
        let status = unsafe {
            AcquireCredentialsHandleW(
                std::ptr::null(),
                pkg.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                std::ptr::null(),
                std::ptr::null(),
                None,
                std::ptr::null(),
                &mut cred,
                std::ptr::null_mut(),
            )
        };
        if status != SEC_E_OK {
            return Err(format!("AcquireCredentialsHandleW(outbound) failed: 0x{status:08X}"));
        }
        Ok(Self {
            cred: CredGuard(cred),
            ctx: None,
            target: wide_null(&format!("host/{host}")),
        })
    }

    pub fn step(&mut self, in_token: Option<&[u8]>) -> Result<(Vec<u8>, bool), String> {
        let mut in_buf = in_token.map(|t| SecBuffer {
            cbBuffer: t.len() as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: t.as_ptr() as *mut _,
        });
        let in_desc = in_buf.as_mut().map(|b| SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: b,
        });
        let mut out_buf = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        let mut out_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut out_buf,
        };
        let mut new_ctx: SecHandle = self
            .ctx
            .as_ref()
            .map(|c| c.0)
            .unwrap_or_else(|| unsafe { std::mem::zeroed() });
        let ctx_in_ptr = self.ctx.as_ref().map_or(std::ptr::null(), |c| &c.0);
        let in_desc_ptr = in_desc.as_ref().map_or(std::ptr::null(), |d| d);
        let mut attrs = 0u32;

        let status = unsafe {
            InitializeSecurityContextW(
                &self.cred.0,
                ctx_in_ptr,
                self.target.as_ptr(),
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH | ISC_REQ_CONFIDENTIALITY,
                0,
                SECURITY_NATIVE_DREP,
                in_desc_ptr,
                0,
                &mut new_ctx,
                &mut out_desc,
                &mut attrs,
                std::ptr::null_mut(),
            )
        };

        if self.ctx.is_none() {
            self.ctx = Some(CtxGuard(new_ctx));
        }

        let out_bytes = unsafe {
            if !out_buf.pvBuffer.is_null() && out_buf.cbBuffer > 0 {
                let s = std::slice::from_raw_parts(
                    out_buf.pvBuffer as *const u8,
                    out_buf.cbBuffer as usize,
                )
                .to_vec();
                FreeContextBuffer(out_buf.pvBuffer);
                s
            } else {
                Vec::new()
            }
        };

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            unsafe {
                CompleteAuthToken(&new_ctx, &out_desc);
            }
        }

        if status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED {
            return Ok((out_bytes, true));
        }
        if status == SEC_I_CONTINUE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            return Ok((out_bytes, false));
        }
        Err(format!("InitializeSecurityContextW failed: 0x{status:08X}"))
    }
}
