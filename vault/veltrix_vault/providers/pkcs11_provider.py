from __future__ import annotations

import ctypes
import os
from ctypes import (
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_ulong,
    c_void_p,
    create_string_buffer,
)
from pathlib import Path

from .base import SecureKeyProvider, StoredSecretRef

CKR_OK = 0
CKF_SERIAL_SESSION = 0x00000004
CKF_RW_SESSION = 0x00000002
CKU_USER = 1
CKO_SECRET_KEY = 4
CKK_GENERIC_SECRET = 0x00000010
CKA_CLASS = 0x00000000
CKA_TOKEN = 0x00000001
CKA_PRIVATE = 0x00000002
CKA_LABEL = 0x00000003
CKA_VALUE = 0x00000011
CKA_KEY_TYPE = 0x00000100
CKA_ID = 0x00000102
CKA_EXTRACTABLE = 0x00000162


class CK_ATTRIBUTE(Structure):
    _fields_ = [("type", c_ulong), ("pValue", c_void_p), ("ulValueLen", c_ulong)]


class CK_FUNCTION_LIST(Structure):
    pass


class HsmUnavailable(RuntimeError):
    pass


def default_pkcs11_module() -> str | None:
    env = os.environ.get("VF_HSM_PKCS11_MODULE")
    if env:
        return env
    for candidate in (
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    ):
        if Path(candidate).is_file():
            return candidate
    return None


class Pkcs11HsmProvider(SecureKeyProvider):
    """PKCS#11 opaque-secret custody. Hardware only if the module is a real HSM."""

    provider_name = "pkcs11"

    def __init__(
        self,
        *,
        module_path: str | None = None,
        pin: str | None = None,
        slot: int | None = None,
        kind: str | None = None,
    ):
        self.module_path = module_path or default_pkcs11_module()
        self.pin = pin if pin is not None else os.environ.get("VF_HSM_PIN", "1234")
        self.slot = slot if slot is not None else int(os.environ.get("VF_HSM_SLOT") or 0)
        env_kind = (kind or os.environ.get("VF_HSM_KIND") or "software").strip().lower()
        self.kind = env_kind if env_kind in ("software", "hardware") else "software"
        self._lib = None
        self._fns = None

    def available(self) -> bool:
        return bool(self.module_path and Path(self.module_path).is_file())

    def describe(self) -> dict:
        present = self.available()
        softhsm = bool(present and "softhsm" in str(self.module_path or "").lower())
        declared_hardware = self.kind == "hardware"
        # Phase 3: never set hardware_hsm from an env var. SoftHSM is software.
        # A future production profile may flip this only after hardware validation.
        hardware_hsm = False
        if not present:
            kind = "none"
            note = "no PKCS#11 module; endpoint file/keychain fallback is not an HSM"
        elif softhsm:
            kind = "software"
            note = "SoftHSM software token; hardware_hsm remains false"
        elif declared_hardware:
            kind = "software"
            note = "VF_HSM_KIND=hardware is not validation; hardware_hsm remains false until hardware validation"
        else:
            kind = "software"
            note = "PKCS#11 module present; treated as software until hardware validation"
        return {
            "provider": self.provider_name,
            "module_path": self.module_path,
            "module_present": present,
            "slot": self.slot,
            "kind": kind,
            "declared_kind": self.kind,
            "softhsm_detected": softhsm,
            "hardware_hsm": hardware_hsm,
            "note": note,
        }

    def _load(self):
        if self._fns is not None:
            return
        if not self.available():
            raise HsmUnavailable("PKCS#11 module not present")
        lib = ctypes.CDLL(self.module_path)
        get_list = lib.C_GetFunctionList
        get_list.argtypes = [POINTER(c_void_p)]
        get_list.restype = c_ulong
        ptr = c_void_p()
        rv = get_list(byref(ptr))
        if rv != CKR_OK or not ptr.value:
            raise HsmUnavailable(f"C_GetFunctionList failed: {rv}")
        self._lib = lib
        self._ptr = ptr
        # Resolve functions from the shared library directly; SoftHSM exports them.
        for name, restype, argtypes in (
            ("C_Initialize", c_ulong, [c_void_p]),
            ("C_Finalize", c_ulong, [c_void_p]),
            ("C_OpenSession", c_ulong, [c_ulong, c_ulong, c_void_p, c_void_p, POINTER(c_ulong)]),
            ("C_CloseSession", c_ulong, [c_ulong]),
            ("C_Login", c_ulong, [c_ulong, c_ulong, c_char_p, c_ulong]),
            ("C_Logout", c_ulong, [c_ulong]),
            ("C_CreateObject", c_ulong, [c_ulong, POINTER(CK_ATTRIBUTE), c_ulong, POINTER(c_ulong)]),
            ("C_FindObjectsInit", c_ulong, [c_ulong, POINTER(CK_ATTRIBUTE), c_ulong]),
            ("C_FindObjects", c_ulong, [c_ulong, POINTER(c_ulong), c_ulong, POINTER(c_ulong)]),
            ("C_FindObjectsFinal", c_ulong, [c_ulong]),
            ("C_GetAttributeValue", c_ulong, [c_ulong, c_ulong, POINTER(CK_ATTRIBUTE), c_ulong]),
            ("C_DestroyObject", c_ulong, [c_ulong, c_ulong]),
        ):
            fn = getattr(lib, name)
            fn.restype = restype
            fn.argtypes = argtypes
            setattr(self, name, fn)
        rv = self.C_Initialize(None)
        if rv not in (CKR_OK, 0x00000190):  # CKR_CRYPTOKI_ALREADY_INITIALIZED
            raise HsmUnavailable(f"C_Initialize failed: {rv}")
        self._fns = True

    def _session(self):
        self._load()
        handle = c_ulong()
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        rv = self.C_OpenSession(self.slot, flags, None, None, byref(handle))
        if rv != CKR_OK:
            raise HsmUnavailable(f"C_OpenSession failed: {rv}")
        pin = self.pin.encode("utf-8")
        rv = self.C_Login(handle.value, CKU_USER, pin, len(pin))
        if rv not in (CKR_OK, 0x00000100):  # CKR_USER_ALREADY_LOGGED_IN
            self.C_CloseSession(handle.value)
            raise HsmUnavailable(f"C_Login failed: {rv}")
        return handle.value

    def store_secret(self, reference: StoredSecretRef, secret: bytes) -> str:
        session = self._session()
        try:
            label = reference.reference.encode("utf-8")
            cls = c_ulong(CKO_SECRET_KEY)
            key_type = c_ulong(CKK_GENERIC_SECRET)
            token = ctypes.c_ubyte(1)
            private = ctypes.c_ubyte(1)
            extractable = ctypes.c_ubyte(1)
            value = create_string_buffer(secret, len(secret))
            attrs = (CK_ATTRIBUTE * 7)(
                CK_ATTRIBUTE(CKA_CLASS, ctypes.cast(byref(cls), c_void_p), ctypes.sizeof(cls)),
                CK_ATTRIBUTE(CKA_KEY_TYPE, ctypes.cast(byref(key_type), c_void_p), ctypes.sizeof(key_type)),
                CK_ATTRIBUTE(CKA_TOKEN, ctypes.cast(byref(token), c_void_p), 1),
                CK_ATTRIBUTE(CKA_PRIVATE, ctypes.cast(byref(private), c_void_p), 1),
                CK_ATTRIBUTE(CKA_LABEL, ctypes.cast(label, c_void_p), len(label)),
                CK_ATTRIBUTE(CKA_ID, ctypes.cast(label, c_void_p), len(label)),
                CK_ATTRIBUTE(CKA_VALUE, ctypes.cast(value, c_void_p), len(secret)),
            )
            obj = c_ulong()
            rv = self.C_CreateObject(session, attrs, 7, byref(obj))
            if rv != CKR_OK:
                raise HsmUnavailable(f"C_CreateObject failed: {rv}")
            return f"pkcs11:label={reference.reference}"
        finally:
            self.C_Logout(session)
            self.C_CloseSession(session)

    def _find(self, session: int, reference: str) -> int:
        label = reference.encode("utf-8")
        tmpl = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(CKA_LABEL, ctypes.cast(label, c_void_p), len(label)))
        rv = self.C_FindObjectsInit(session, tmpl, 1)
        if rv != CKR_OK:
            raise HsmUnavailable(f"C_FindObjectsInit failed: {rv}")
        obj = c_ulong()
        count = c_ulong()
        rv = self.C_FindObjects(session, byref(obj), 1, byref(count))
        self.C_FindObjectsFinal(session)
        if rv != CKR_OK or count.value != 1:
            raise KeyError(reference)
        return obj.value

    def load_secret(self, reference: str) -> bytes:
        label = reference.split("pkcs11:label=", 1)[-1]
        session = self._session()
        try:
            obj = self._find(session, label)
            probe = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(CKA_VALUE, None, 0))
            rv = self.C_GetAttributeValue(session, obj, probe, 1)
            if rv != CKR_OK:
                raise HsmUnavailable(f"C_GetAttributeValue size failed: {rv}")
            buf = create_string_buffer(probe[0].ulValueLen)
            probe[0].pValue = ctypes.cast(buf, c_void_p)
            rv = self.C_GetAttributeValue(session, obj, probe, 1)
            if rv != CKR_OK:
                raise HsmUnavailable(f"C_GetAttributeValue failed: {rv}")
            return buf.raw[: probe[0].ulValueLen]
        finally:
            self.C_Logout(session)
            self.C_CloseSession(session)

    def delete_secret(self, reference: str) -> None:
        label = reference.split("pkcs11:label=", 1)[-1]
        session = self._session()
        try:
            obj = self._find(session, label)
            rv = self.C_DestroyObject(session, obj)
            if rv != CKR_OK:
                raise HsmUnavailable(f"C_DestroyObject failed: {rv}")
        finally:
            self.C_Logout(session)
            self.C_CloseSession(session)
