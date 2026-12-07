from app.auth import check_password, hash_password


def test_round_trip():
    assert check_password("s3cret", hash_password("s3cret"))


def test_wrong_password():
    assert not check_password("nope", hash_password("s3cret"))


def test_old_md5_hash_is_refused():
    assert not check_password("abc", "900150983cd24fb0d6963f7d28e17f72")
