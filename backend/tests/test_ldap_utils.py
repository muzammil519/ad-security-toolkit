import struct
import uuid

from app.adapters.ldap_utils import (
    parse_sid, decode_uac, parse_dangerous_aces,
    UAC_ACCOUNTDISABLE, UAC_DONT_EXPIRE_PASSWORD, UAC_TRUSTED_FOR_DELEGATION,
    UAC_DONT_REQUIRE_PREAUTH, SE_DACL_PRESENT,
    _GUID_FORCE_CHANGE_PASSWORD, _GUID_MEMBER_ATTRIBUTE,
)


def _build_sid_bytes(revision, authority, sub_authorities):
    data = bytes([revision, len(sub_authorities)])
    data += authority.to_bytes(6, "big")
    for s in sub_authorities:
        data += struct.pack("<I", s)
    return data


def test_parse_sid_well_known_domain_admins_pattern():
    sid_bytes = _build_sid_bytes(1, 5, [21, 111111111, 222222222, 333333333, 512])
    assert parse_sid(sid_bytes) == "S-1-5-21-111111111-222222222-333333333-512"


def test_parse_sid_empty_returns_empty_string():
    assert parse_sid(b"") == ""


def test_decode_uac_enabled_normal_account():
    flags = decode_uac(0x0200)  # NORMAL_ACCOUNT, no other bits
    assert flags["enabled"] is True
    assert flags["password_never_expires"] is False
    assert flags["trusted_for_delegation"] is False


def test_decode_uac_disabled_account():
    flags = decode_uac(0x0200 | UAC_ACCOUNTDISABLE)
    assert flags["enabled"] is False


def test_decode_uac_service_account_misconfig_pattern():
    """Mirrors the planted svc-legacy-admin pattern: never-expires + unconstrained delegation."""
    uac = 0x0200 | UAC_DONT_EXPIRE_PASSWORD | UAC_TRUSTED_FOR_DELEGATION
    flags = decode_uac(uac)
    assert flags["password_never_expires"] is True
    assert flags["trusted_for_delegation"] is True
    assert flags["enabled"] is True


def test_decode_uac_asrep_roastable():
    flags = decode_uac(0x0200 | UAC_DONT_REQUIRE_PREAUTH)
    assert flags["does_not_require_preauth"] is True


# ---------------------------------------------------------------------------
# Security descriptor / DACL parsing
# ---------------------------------------------------------------------------

def _sid_bytes(sub_authorities, authority=5, revision=1):
    return _build_sid_bytes(revision, authority, sub_authorities)


def _build_sd_with_dacl(aces: bytes, ace_count: int) -> bytes:
    """Builds a minimal relative-form security descriptor with only a DACL."""
    header_len = 20
    acl_header = struct.pack("<BBHHH", 4, 0, 8 + len(aces), ace_count, 0)
    sd = struct.pack(
        "<BBHIIII",
        1, 0,               # revision, sbz1
        SE_DACL_PRESENT,    # control
        0, 0, 0,             # offset_owner, offset_group, offset_sacl
        header_len,          # offset_dacl
    )
    assert len(sd) == header_len
    return sd + acl_header + aces


def _access_allowed_ace(access_mask: int, sid: bytes, ace_flags: int = 0) -> bytes:
    body = struct.pack("<I", access_mask) + sid
    size = 4 + len(body)
    return struct.pack("<BBH", 0x00, ace_flags, size) + body


def _access_allowed_object_ace(access_mask: int, object_type_guid: str, sid: bytes,
                                ace_flags: int = 0) -> bytes:
    flags = 0x00000001  # ACE_OBJECT_TYPE_PRESENT
    guid_bytes = uuid.UUID(object_type_guid).bytes_le
    body = struct.pack("<II", access_mask, flags) + guid_bytes + sid
    size = 4 + len(body)
    return struct.pack("<BBH", 0x05, ace_flags, size) + body


def test_dacl_parsing_detects_generic_all():
    trustee = _sid_bytes([21, 1, 2, 3, 4444])
    ace = _access_allowed_ace(0x10000000, trustee)  # GENERIC_ALL
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert len(results) == 1
    assert results[0]["right"] == "GenericAll"
    assert results[0]["trustee_sid"] == "S-1-5-21-1-2-3-4444"
    assert results[0]["inherited"] is False


def test_dacl_parsing_detects_write_dacl_over_domain_admins():
    trustee = _sid_bytes([21, 1, 2, 3, 9999])
    ace = _access_allowed_ace(0x00040000, trustee)  # WRITE_DAC
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results[0]["right"] == "WriteDacl"


def test_dacl_parsing_detects_force_change_password_object_ace():
    trustee = _sid_bytes([21, 1, 2, 3, 5555])
    ace = _access_allowed_object_ace(0x00000100, _GUID_FORCE_CHANGE_PASSWORD, trustee)
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results[0]["right"] == "ForceChangePassword"


def test_dacl_parsing_detects_add_member_object_ace():
    trustee = _sid_bytes([21, 1, 2, 3, 6666])
    ace = _access_allowed_object_ace(0x00000020, _GUID_MEMBER_ATTRIBUTE, trustee)
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results[0]["right"] == "AddMember"


def test_dacl_parsing_ignores_non_dangerous_read_right():
    trustee = _sid_bytes([21, 1, 2, 3, 7777])
    ace = _access_allowed_ace(0x00020004, trustee)  # READ_CONTROL | some read bits, no dangerous bits
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results == []


def test_dacl_parsing_ignores_deny_aces():
    """ACCESS_DENIED (type 0x01) must never be reported as a grant."""
    trustee = _sid_bytes([21, 1, 2, 3, 8888])
    body = struct.pack("<I", 0x10000000) + trustee  # would be GenericAll if it were an ALLOW ace
    ace = struct.pack("<BBH", 0x01, 0, 4 + len(body)) + body  # type 0x01 = ACCESS_DENIED
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results == []


def test_dacl_parsing_marks_inherited_aces():
    trustee = _sid_bytes([21, 1, 2, 3, 1212])
    ace = _access_allowed_ace(0x10000000, trustee, ace_flags=0x10)  # INHERITED_ACE
    sd = _build_sd_with_dacl(ace, ace_count=1)

    results = parse_dangerous_aces(sd)
    assert results[0]["inherited"] is True


def test_dacl_parsing_handles_multiple_aces_in_one_dacl():
    t1 = _sid_bytes([21, 1, 2, 3, 111])
    t2 = _sid_bytes([21, 1, 2, 3, 222])
    aces = _access_allowed_ace(0x10000000, t1) + _access_allowed_ace(0x00080000, t2)
    sd = _build_sd_with_dacl(aces, ace_count=2)

    results = parse_dangerous_aces(sd)
    assert len(results) == 2
    assert {r["right"] for r in results} == {"GenericAll", "WriteOwner"}


def test_dacl_parsing_no_dacl_present_returns_empty():
    """control bit SE_DACL_PRESENT unset -> no DACL to parse."""
    sd = struct.pack("<BBHIIII", 1, 0, 0, 0, 0, 0, 20)  # control=0
    assert parse_dangerous_aces(sd) == []


def test_dacl_parsing_empty_bytes_returns_empty():
    assert parse_dangerous_aces(b"") == []
    assert parse_dangerous_aces(b"short") == []
