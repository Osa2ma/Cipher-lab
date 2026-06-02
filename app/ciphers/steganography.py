from PIL import Image
import io
import os


DELIMITER = "##END##"


def encode_message(image_path: str, message: str) -> Image.Image:
    """
    Hide a text message inside an image using LSB steganography.

    STEP BY STEP:
    1. Open the image and get its pixels
    2. Convert the message + delimiter to binary
    3. For each bit of the message, modify the LSB of successive
       pixel color channels (R, G, B of pixel 0, then R, G, B of pixel 1, etc.)
    4. Return the modified image (looks identical to the original)

    HOW WE MODIFY THE LSB:
    To set LSB=0: value = value & 0xFE  (clear the last bit using AND with 11111110)
    To set LSB=1: value = value | 0x01  (set the last bit using OR with 00000001)

    Alternatively: value = (value & 0xFE) | bit
    This clears the LSB first, then sets it to our desired bit.

    Args:
        image_path: Path to the source image (PNG recommended).
        message:    The text to hide inside the image.

    Returns:
        A PIL Image object with the message hidden in it.

    Raises:
        ValueError: If the message is too long for the image.
    """
    # Open image and ensure it's in RGB mode
    img = Image.open(image_path)
    if img.mode != 'RGB':
        img = img.convert('RGB')

    # Add delimiter so we know where the message ends during decoding
    full_message = message + DELIMITER

    # Convert message to binary string
    # Each character → 8-bit binary representation
    # Example: 'H' = 72 = 01001000
    binary_message = ''.join(format(ord(char), '08b') for char in full_message)

    # Check if image has enough capacity
    width, height = img.size
    max_bits = width * height * 3  # 3 channels per pixel
    if len(binary_message) > max_bits:
        raise ValueError(
            f"Message too long! Image can hold {max_bits // 8} characters, "
            f"but message needs {len(full_message)} characters."
        )

    # Get pixel data
    pixels = list(img.getdata())
    new_pixels = []
    bit_index = 0

    for pixel in pixels:
        new_channels = []
        for channel_value in pixel:
            if bit_index < len(binary_message):
                # Modify the LSB of this channel
                # Clear LSB (& 0xFE), then set it to our bit (| bit)
                bit = int(binary_message[bit_index])
                new_value = (channel_value & 0xFE) | bit
                new_channels.append(new_value)
                bit_index += 1
            else:
                # No more bits to hide - keep original value
                new_channels.append(channel_value)
        new_pixels.append(tuple(new_channels))

    # Create new image with modified pixels
    new_img = Image.new(img.mode, img.size)
    new_img.putdata(new_pixels)

    return new_img


def decode_message(image_path: str) -> str:
    """
    Extract a hidden message from an image using LSB steganography.

    STEP BY STEP:
    1. Open the image and read all pixel values
    2. Extract the LSB from each color channel
    3. Group every 8 bits into a character
    4. Stop when we find the DELIMITER

    HOW WE EXTRACT THE LSB:
    value & 0x01 gives us just the last bit (AND with 00000001)
    Example: 149 (10010101) & 1 = 1, 200 (11001000) & 1 = 0

    Args:
        image_path: Path to the image containing hidden data.

    Returns:
        The extracted message string.

    Raises:
        ValueError: If no hidden message is found (no delimiter detected).
    """
    img = Image.open(image_path)
    if img.mode != 'RGB':
        img = img.convert('RGB')

    pixels = list(img.getdata())

    # Extract all LSBs
    bits = []
    for pixel in pixels:
        for channel_value in pixel:
            bits.append(str(channel_value & 0x01))

    # Group bits into characters (8 bits each)
    message = []
    for i in range(0, len(bits) - 7, 8):
        byte = ''.join(bits[i:i + 8])
        char = chr(int(byte, 2))
        message.append(char)

        # Check for delimiter
        current_text = ''.join(message)
        if current_text.endswith(DELIMITER):
            # Remove delimiter and return
            return current_text[:-len(DELIMITER)]

    raise ValueError("No hidden message found in this image.")


def decode_message_from_bytes(image_bytes: bytes) -> str:
    """
    Decode a hidden message from image bytes (for uploaded files).

    Args:
        image_bytes: Raw bytes of a PNG image.

    Returns:
        The extracted message string.
    """
    img = Image.open(io.BytesIO(image_bytes))
    if img.mode != 'RGB':
        img = img.convert('RGB')

    pixels = list(img.getdata())
    bits = []
    for pixel in pixels:
        for channel_value in pixel:
            bits.append(str(channel_value & 0x01))

    message = []
    for i in range(0, len(bits) - 7, 8):
        byte = ''.join(bits[i:i + 8])
        char = chr(int(byte, 2))
        message.append(char)

        current_text = ''.join(message)
        if current_text.endswith(DELIMITER):
            return current_text[:-len(DELIMITER)]

    raise ValueError("No hidden message found in this image.")


def encode_message_from_bytes(image_bytes: bytes, message: str) -> bytes:
    """
    Encode a message into image bytes and return the result as PNG bytes.

    Args:
        image_bytes: Raw bytes of the source image.
        message:     The text to hide.

    Returns:
        PNG image bytes with the message hidden.
    """
    img = Image.open(io.BytesIO(image_bytes))
    if img.mode != 'RGB':
        img = img.convert('RGB')

    full_message = message + DELIMITER
    binary_message = ''.join(format(ord(char), '08b') for char in full_message)

    width, height = img.size
    max_bits = width * height * 3
    if len(binary_message) > max_bits:
        raise ValueError(
            f"Message too long! Image can hold {max_bits // 8} characters, "
            f"but message needs {len(full_message)} characters."
        )

    pixels = list(img.getdata())
    new_pixels = []
    bit_index = 0

    for pixel in pixels:
        new_channels = []
        for channel_value in pixel:
            if bit_index < len(binary_message):
                bit = int(binary_message[bit_index])
                new_value = (channel_value & 0xFE) | bit
                new_channels.append(new_value)
                bit_index += 1
            else:
                new_channels.append(channel_value)
        new_pixels.append(tuple(new_channels))

    new_img = Image.new(img.mode, img.size)
    new_img.putdata(new_pixels)

    # Convert to bytes
    buffer = io.BytesIO()
    new_img.save(buffer, format='PNG')
    return buffer.getvalue()
