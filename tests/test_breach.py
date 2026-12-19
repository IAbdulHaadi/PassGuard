import io
import urllib.error

from passguard.breach import check_breach, hash_parts


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_hash_parts():
    # SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    assert hash_parts("password") == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")


def test_only_prefix_is_sent_and_match_found():
    sent = {}

    def opener(request, timeout):
        sent["url"] = request.full_url
        return FakeResponse(b"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n")

    result = check_breach("password", opener=opener)
    # Only the 5-character hash prefix is sent: never the password or the full hash.
    assert sent["url"] == "https://api.pwnedpasswords.com/range/5BAA6"
    assert result == {"checked": True, "found": True, "count": 9659365, "hash_prefix_sent": "5BAA6"}


def test_not_found_and_padding_entries():
    opener = lambda request, timeout: FakeResponse(b"1E4C9B93F3F0682250B6CF8331B7EE68FD9:0\r\n")
    result = check_breach("password", opener=opener)
    assert result["found"] is False and result["count"] == 0


def test_network_error_is_reported():
    def opener(request, timeout):
        raise urllib.error.URLError("offline")

    result = check_breach("password", opener=opener)
    assert result["checked"] is False and "error" in result
