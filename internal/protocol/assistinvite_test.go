package protocol

import "testing"

func TestAssistInviteIDs(t *testing.T) {
	id := NewAssistInviteID([5]byte{0xff, 0, 0x12, 0x34, 0x56})
	if len(id) != AssistInviteIDLength || NormalizeAssistInviteID(id) != id {
		t.Fatalf("id=%q", id)
	}
	for in, want := range map[string]string{"abcd-2345": "ABCD2345", "ABCD 2345": "ABCD2345", "oilO0000": "0110" + "0000", "ABCD234U": "", "ABCD234": "", "ÄBCD2345": ""} {
		if got := NormalizeAssistInviteID(in); got != want {
			t.Fatalf("Normalize(%q)=%q want %q", in, got, want)
		}
	}
	if ParseAssistInviteInput("https://h.test/a/abcd2345", "h.test") != "ABCD2345" || ParseAssistInviteInput("https://evil.test/a/ABCD2345", "h.test") != "" ||
		ParseAssistInviteInput("http://h.test/a/ABCD2345", "h.test") != "" {
		t.Fatal("link parsing")
	}
	if NormalizeAssistanceCodeInput(" 123 456 ") != "123456" || NormalizeAssistanceCodeInput("12345a") != "" || NormalizeAssistanceCodeInput("1234567") != "" {
		t.Fatal("code normalisation")
	}
	if AssistInviteCodeDigest("ABCD2345", "123456") == AssistInviteCodeDigest("ABCD2346", "123456") {
		t.Fatal("digest not bound to ID")
	}
}

func TestFixedAccessInput(t *testing.T) {
	for raw, want := range map[string]string{"012 345 678": "012345678", "mac-AbC.etc_0": "mac-AbC.etc_0", "/a/invite": "", "foo bar": "", "..host": ""} {
		if FixedDeviceID(raw) != want {
			t.Fatal("unexpected fixed device normalization")
		}
	}
	for value, want := range map[string]bool{"": false, "abcdef": false, "abcdefg": false, "abcdefgh": true, "has spaces": false, "012345": true, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123": true, "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234": false} {
		if ValidFixedAccessCode(value) != want || (want && !ValidAssistanceCode(FixedAccessPrefix+value)) {
			t.Fatal("fixed access validation differs from sealed guest envelope")
		}
	}
}
