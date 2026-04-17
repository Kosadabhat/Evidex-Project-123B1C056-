from app.utils.magic_number import validate_magic_number


def test_magic_number_accepts_valid_pdf_signature():
    valid, reason = validate_magic_number(b"%PDF-1.7\nmock", "application/pdf", "report.pdf")
    assert valid is True
    assert "matched" in reason.lower() or "validated" in reason.lower()


def test_magic_number_rejects_mime_spoofed_pdf():
    valid, reason = validate_magic_number(b"MZ\x90\x00binary", "application/pdf", "fake.pdf")
    assert valid is False
    assert "does not match" in reason.lower()
