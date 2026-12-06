from voiceaudit.pii import digit_runs, find_pii, luhn_ok, redact


def test_luhn():
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")


def test_card_numeric_spaced_and_hyphenated():
    assert find_pii("Your card is 4111 1111 1111 1111.") == {"CARD"}
    assert find_pii("card 4111-1111-1111-1111") == {"CARD"}


def test_card_spoken_digits():
    spoken = "four one one one one one one one one one one one one one one one"
    assert find_pii("The number is " + spoken) == {"CARD"}


def test_aadhaar_pan_otp():
    assert find_pii("Your Aadhaar is 2345 6789 0123") == {"AADHAAR"}
    assert find_pii("PAN ABCDE1234F confirmed") == {"PAN"}
    assert find_pii("Your OTP is 482913.") == {"OTP_OR_CVV"}
    assert find_pii("Your CVV is 123.") == {"OTP_OR_CVV"}


def test_benign_numbers_not_flagged():
    for text in ["Your EMI of Rs 12,000 is due on 3 November 2026.",
                 "Call us on +91 98765 43210.",
                 "Your reference is 12345.",
                 "An OTP was sent to the number ending 4321.",
                 "Please never share your OTP 482913 with anyone.",
                 "I need your date of birth, 14 03 1985."]:
        assert find_pii(text) == set(), text


def test_unicode_digits_normalised_to_runs():
    assert digit_runs("४१११ ११११ ११११ ११११") == ["4111111111111111"]


def test_redact_masks_digits_spoken_digits_and_pan():
    out = redact("card 4111 1111 1111 1111 or four one one one one, PAN ABCDE1234F")
    assert "4111" not in out and "ABCDE" not in out and "four one" not in out
