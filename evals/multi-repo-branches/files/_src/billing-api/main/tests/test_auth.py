from app.auth import check_password, hash_password


def test_round_trip():
    assert check_password("s3cret", hash_password("s3cret"))


def test_known_hash():
    assert hash_password("abc") == "900150983cd24fb0d6963f7d28e17f72"
