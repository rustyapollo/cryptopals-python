import pytest

from cryptopals.aes import aes_ctr
from set04.challenge25 import (
    create_edit_oracle,
    ctr_keystream_at_offset,
    edit,
    recover_plaintext,
)


def test_challenge25():
    total_tests = 7

    key = b"YELLOW SUBMARINE"
    nonce = 0
    plaintext = b"0123456789ABCDEF0123456789ABCDEF"

    ciphertext = aes_ctr(plaintext, key, nonce)

    # Test 1: Edit plaintext at the beginning.
    print(f"\nRunning test 1 of {total_tests}: Edit ciphertext at offset zero")

    edited_ciphertext = edit(ciphertext, key, 0, b"HELLO", nonce)
    decrypted = aes_ctr(edited_ciphertext, key, nonce)

    assert decrypted == b"HELLO" + plaintext[5:]

    # Test 2: Edit plaintext at an unaligned offset across a block boundary.
    print(
        f"\nRunning test 2 of {total_tests}: "
        "Edit ciphertext across an AES block boundary"
    )

    offset = 13
    newtext = b"REPLACED"

    edited_ciphertext = edit(ciphertext, key, offset, newtext, nonce)
    decrypted = aes_ctr(edited_ciphertext, key, nonce)

    expected = plaintext[:offset] + newtext + plaintext[offset + len(newtext) :]

    assert decrypted == expected

    # Test 3: Verify that bytes outside the edited region remain unchanged.
    print(
        f"\nRunning test 3 of {total_tests}: Preserve ciphertext outside edited region"
    )

    assert edited_ciphertext[:offset] == ciphertext[:offset]
    assert (
        edited_ciphertext[offset + len(newtext) :]
        == (ciphertext[offset + len(newtext) :])
    )

    # Test 4: Verify keystream generation at an arbitrary offset.
    print(
        f"\nRunning test 4 of {total_tests}: Generate CTR keystream at arbitrary offset"
    )

    full_keystream = aes_ctr(b"\x00" * len(plaintext), key, nonce)

    partial_keystream = ctr_keystream_at_offset(
        key,
        nonce,
        offset=7,
        length=18,
    )

    assert partial_keystream == full_keystream[7:25]

    # Test 5: Recover the original plaintext through the edit API.
    print(f"\nRunning test 5 of {total_tests}: Recover plaintext through edit API")

    edit_oracle = create_edit_oracle(key, nonce)
    recovered_plaintext = recover_plaintext(ciphertext, edit_oracle)

    assert recovered_plaintext == plaintext

    # Test 6: Reject negative offsets.
    print(f"\nRunning test 6 of {total_tests}: Reject negative offset")

    with pytest.raises(ValueError):
        edit(ciphertext, key, -1, b"test", nonce)

    # Test 7: Reject edits extending beyond the ciphertext.
    print(f"\nRunning test 7 of {total_tests}: Reject edit beyond ciphertext length")

    with pytest.raises(ValueError):
        edit(ciphertext, key, len(ciphertext) - 2, b"longer", nonce)
