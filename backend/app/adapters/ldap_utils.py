"""
Low-level, read-only parsing helpers for raw Active Directory wire formats:
SIDs, the userAccountControl bitmask, and binary security descriptors.

Nothing in this module ever performs a network call — it only decodes bytes
already retrieved by a read-only LDAP search. Kept separate from
ldap_adapter.py so the parsing logic (the part with real correctness risk)
can be unit-tested with hand-built byte strings, with no directory server
required.
"""
import struct
import uuid

# ---------------------------------------------------------------------------
# SID parsing
# ---------------------------------------------------------------------------

def parse_sid(data: bytes) -> str:
    """Decodes a binary SID (as returned by AD for objectSid) into its
    string form, e.g. S-1-5-21-111111111-222222222-333333333-512."""
    if not data:
        return ""
    revision = data[0]
    sub_auth_count = data[1]
    # authority is a 48-bit big-endian value
    authority = int.from_bytes(data[2:8], byteorder="big")
    sub_authorities = struct.unpack(f"<{sub_auth_count}I", data[8:8 + 4 * sub_auth_count])
    return "S-{}-{}-{}".format(revision, authority, "-".join(str(s) for s in sub_authorities))


# ---------------------------------------------------------------------------
# userAccountControl decoding
# ---------------------------------------------------------------------------

UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_SMARTCARD_REQUIRED = 0x40000
UAC_TRUSTED_FOR_DELEGATION = 0x80000        # unconstrained delegation
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000  # constrained delegation w/ protocol transition
UAC_DONT_REQUIRE_PREAUTH = 0x400000


def decode_uac(uac: int) -> dict:
    """Returns only the safe, non-secret account-flag booleans this toolkit
    needs. Never touches or infers anything about the actual password value."""
    return {
        "enabled": not bool(uac & UAC_ACCOUNTDISABLE),
        "password_not_required": bool(uac & UAC_PASSWD_NOTREQD),
        "password_never_expires": bool(uac & UAC_DONT_EXPIRE_PASSWORD),
        "smartcard_required": bool(uac & UAC_SMARTCARD_REQUIRED),
        "trusted_for_delegation": bool(uac & UAC_TRUSTED_FOR_DELEGATION),
        "trusted_to_auth_for_delegation": bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        "does_not_require_preauth": bool(uac & UAC_DONT_REQUIRE_PREAUTH),
    }


# ---------------------------------------------------------------------------
# Security descriptor / DACL parsing (dangerous ACEs only)
# ---------------------------------------------------------------------------

# Standard/generic access-mask bits we care about
_MASK_GENERIC_ALL = 0x10000000
_MASK_GENERIC_WRITE = 0x40000000
_MASK_WRITE_DAC = 0x00040000     # WriteDacl
_MASK_WRITE_OWNER = 0x00080000   # WriteOwner
_MASK_WRITE_PROPERTY = 0x00000020
_MASK_CONTROL_ACCESS = 0x00000100  # extended/control right

# Well-known extended-right / attribute GUIDs (lowercase, hyphenated)
_GUID_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
_GUID_MEMBER_ATTRIBUTE = "bf9679c0-0de6-11d0-a285-00aa003049e2"

# ACE types we treat as a grant (ACCESS_ALLOWED, ACCESS_ALLOWED_OBJECT).
# DENY ace types (0x01, 0x06) are intentionally excluded — a deny is not a grant.
_ACE_TYPE_ACCESS_ALLOWED = 0x00
_ACE_TYPE_ACCESS_ALLOWED_OBJECT = 0x05

_ACE_OBJECT_TYPE_PRESENT = 0x00000001

SE_DACL_PRESENT = 0x0004


def _parse_guid(data: bytes) -> str:
    # AD object-type GUIDs are stored in Microsoft's mixed-endian GUID format.
    return str(uuid.UUID(bytes_le=data))


def _ace_rights(access_mask: int, object_type: str | None) -> list[str]:
    rights = []
    if access_mask & _MASK_GENERIC_ALL:
        rights.append("GenericAll")
    if access_mask & _MASK_GENERIC_WRITE:
        rights.append("GenericWrite")
    if access_mask & _MASK_WRITE_DAC:
        rights.append("WriteDacl")
    if access_mask & _MASK_WRITE_OWNER:
        rights.append("WriteOwner")
    if access_mask & _MASK_CONTROL_ACCESS and object_type == _GUID_FORCE_CHANGE_PASSWORD:
        rights.append("ForceChangePassword")
    if access_mask & _MASK_WRITE_PROPERTY and object_type == _GUID_MEMBER_ATTRIBUTE:
        rights.append("AddMember")
    return rights


def parse_dangerous_aces(sd_bytes: bytes) -> list[dict]:
    """
    Parses a raw (relative-form) security descriptor and returns only ACEs
    that grant one of the rights this toolkit treats as dangerous (see
    app.services.graph.DANGEROUS_RIGHTS). Every other ACE — read rights,
    ordinary property grants, deny ACEs — is skipped; this is intentionally
    not a full security-descriptor dump (see Phase 1 spec: "interesting/
    dangerous ACEs only").

    Returns: [{"trustee_sid": "S-1-5-...", "right": "GenericAll", "inherited": bool}, ...]
    """
    if not sd_bytes or len(sd_bytes) < 20:
        return []

    control = struct.unpack_from("<H", sd_bytes, 2)[0]
    if not (control & SE_DACL_PRESENT):
        return []

    offset_dacl = struct.unpack_from("<I", sd_bytes, 16)[0]
    if offset_dacl == 0 or offset_dacl >= len(sd_bytes):
        return []

    ace_count = struct.unpack_from("<H", sd_bytes, offset_dacl + 4)[0]
    pos = offset_dacl + 8  # ACL header is 8 bytes
    results = []

    for _ in range(ace_count):
        if pos + 4 > len(sd_bytes):
            break
        ace_type, ace_flags, ace_size = struct.unpack_from("<BBH", sd_bytes, pos)
        ace_body = sd_bytes[pos + 4: pos + ace_size]
        inherited = bool(ace_flags & 0x10)  # INHERITED_ACE

        if ace_type == _ACE_TYPE_ACCESS_ALLOWED:
            access_mask = struct.unpack_from("<I", ace_body, 0)[0]
            sid = parse_sid(ace_body[4:])
            for right in _ace_rights(access_mask, object_type=None):
                results.append({"trustee_sid": sid, "right": right, "inherited": inherited})

        elif ace_type == _ACE_TYPE_ACCESS_ALLOWED_OBJECT:
            access_mask, flags = struct.unpack_from("<II", ace_body, 0)
            cursor = 8
            object_type = None
            if flags & _ACE_OBJECT_TYPE_PRESENT:
                object_type = _parse_guid(ace_body[cursor:cursor + 16])
                cursor += 16
            if flags & 0x00000002:  # ACE_INHERITED_OBJECT_TYPE_PRESENT
                cursor += 16
            sid = parse_sid(ace_body[cursor:])
            for right in _ace_rights(access_mask, object_type):
                results.append({"trustee_sid": sid, "right": right, "inherited": inherited})

        pos += ace_size

    return results
