# Padding utilities for Cryptopals.

def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    # If the data length is already a multiple of the block size, add a complete block of padding.
    if (len(data) % block_size) == 0:
        return data + bytes([block_size] * block_size)
    # Apply PKCS#7 padding to the input data to make its length a multiple of block_size.
    padding_length = block_size - (len(data) % block_size)
    padding = bytes([padding_length] * padding_length)
    return data + padding

def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    # Check if the data length is a multiple of the block size.
    if len(data) == 0 or (len(data) % block_size) != 0:
        raise ValueError("Invalid data length for PKCS#7 unpadding.")
    
    # Get the value of the last byte, which indicates the padding length.
    padding_length = data[-1]
    
    # Validate the padding length.
    if padding_length < 1 or padding_length > block_size:
        raise ValueError("Invalid padding length.")
    
    # Check that all padding bytes are correct.
    if data[-padding_length:] != bytes([padding_length] * padding_length):
        raise ValueError("Invalid PKCS#7 padding.")
    
    # Return the unpadded data by slicing off the padding bytes.
    return data[:-padding_length]


def is_pkcs7_padded(data: bytes, block_size: int) -> bool:
    # Check if the data length is a multiple of the block size.
    if len(data) == 0 or (len(data) % block_size) != 0:
        return False
    
    # Get the value of the last byte, which indicates the padding length.
    padding_length = data[-1]
    
    # Validate the padding length.
    if padding_length < 1 or padding_length > block_size:
        return False
    
    # Check that all padding bytes are correct.
    if data[-padding_length:] != bytes([padding_length] * padding_length):
        return False
    
    return True
