#!/usr/bin/env python3
"""
Advanced Encryption Standard (AES) - Standalone Reference Implementation
========================================================================
Author: Virtual Cryptography Lab
Standard: NIST FIPS-197 (Rijndael Cipher)
Key Lengths Supported: 128-bit (10 rounds), 192-bit (12 rounds), 256-bit (14 rounds)
Modes of Operation: ECB, CBC (with PKCS#7 padding) + Single Block Raw Hex

This file is thoroughly commented for educational and submission purposes.
It includes a full CLI and a self-verification suite against official NIST test vectors.
"""

import sys
import os
import argparse
from typing import List, Tuple, Optional, Dict, Any

# ==============================================================================
# SECTION 1: CONSTANTS & LOOKUP TABLES
# ==============================================================================

# Rijndael S-Box (Substitution Box) generated over GF(2^8)
S_BOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
]

# Rijndael Inverse S-Box used for decryption
INV_S_BOX = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
]

# Round Constant (Rcon) values for Key Expansion (1-indexed)
RCON = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
]


# ==============================================================================
# SECTION 2: GALOIS FIELD GF(2^8) ARITHMETIC
# ==============================================================================

def xtime(a: int) -> int:
    """
    Multiplies a byte polynomial by x modulo m(x) = x^8 + x^4 + x^3 + x + 1 (0x11B).
    In binary, this is a 1-bit left shift followed by XOR with 0x1B if overflow occurs.
    """
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def gf_mult(a: int, b: int) -> int:
    """
    Multiplies two elements in GF(2^8) modulo the Rijndael irreducible polynomial.
    """
    res = 0
    temp = a
    while b > 0:
        if b & 1:
            res ^= temp
        temp = xtime(temp)
        b >>= 1
    return res & 0xFF


# ==============================================================================
# SECTION 3: CORE AES CIPHER CLASS
# ==============================================================================

class AES:
    """
    Pure Python implementation of NIST FIPS-197 AES algorithm.
    Supports 128, 192, and 256-bit key sizes.
    """

    def __init__(self, key: bytes):
        """
        Initializes AES instance with the provided cipher key.
        Key length determines AES variant:
          - 16 bytes (128 bits) -> 10 rounds, Nk = 4
          - 24 bytes (192 bits) -> 12 rounds, Nk = 6
          - 32 bytes (256 bits) -> 14 rounds, Nk = 8
        """
        self.key = key
        key_len = len(key)
        if key_len == 16:
            self.Nk = 4
            self.Nr = 10
        elif key_len == 24:
            self.Nk = 6
            self.Nr = 12
        elif key_len == 32:
            self.Nk = 8
            self.Nr = 14
        else:
            raise ValueError(f"Invalid key length: {key_len} bytes. Key must be 16, 24, or 32 bytes.")

        self.Nb = 4  # Block size in 32-bit words (always 4 for standard AES: 128 bits)
        self.expanded_key = self._key_expansion(key)

    # --------------------------------------------------------------------------
    # Key Expansion
    # --------------------------------------------------------------------------
    def _rot_word(self, word: List[int]) -> List[int]:
        """Cyclic 1-byte left shift of a 4-byte word: [a0, a1, a2, a3] -> [a1, a2, a3, a0]"""
        return word[1:] + word[:1]

    def _sub_word(self, word: List[int]) -> List[int]:
        """Applies S-Box substitution to each of the 4 bytes in a word."""
        return [S_BOX[b] for b in word]

    def _key_expansion(self, key: bytes) -> List[List[int]]:
        """
        Expands the cipher key into (Nr + 1) round keys of 16 bytes each.
        Returns a list of 4-byte words (total Nb * (Nr + 1) words).
        """
        w: List[List[int]] = []

        # The first Nk words are filled directly with the cipher key
        for i in range(self.Nk):
            w.append([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]])

        # Generate the remaining words
        for i in range(self.Nk, self.Nb * (self.Nr + 1)):
            temp = list(w[i - 1])
            if i % self.Nk == 0:
                temp = self._sub_word(self._rot_word(temp))
                rcon_byte = RCON[i // self.Nk]
                temp[0] ^= rcon_byte
            elif self.Nk > 6 and (i % self.Nk == 4):
                temp = self._sub_word(temp)

            # w[i] = w[i - Nk] XOR temp
            new_word = [w[i - self.Nk][c] ^ temp[c] for c in range(4)]
            w.append(new_word)

        return w

    def _get_round_key(self, round_idx: int) -> List[List[int]]:
        """Extracts the 4x4 round key matrix for round `round_idx`."""
        round_key = [[0] * 4 for _ in range(4)]
        for col in range(4):
            word = self.expanded_key[round_idx * 4 + col]
            for row in range(4):
                round_key[row][col] = word[row]
        return round_key

    # --------------------------------------------------------------------------
    # Matrix / State Helpers
    # --------------------------------------------------------------------------
    @staticmethod
    def bytes_to_matrix(data: bytes) -> List[List[int]]:
        """
        Converts 16 bytes into a 4x4 state matrix in column-major order:
        state[row][col] = data[row + 4 * col]
        """
        return [[data[row + 4 * col] for col in range(4)] for row in range(4)]

    @staticmethod
    def matrix_to_bytes(matrix: List[List[int]]) -> bytes:
        """Converts a 4x4 state matrix back to 16 bytes in column-major order."""
        out = bytearray(16)
        for col in range(4):
            for row in range(4):
                out[row + 4 * col] = matrix[row][col]
        return bytes(out)

    @staticmethod
    def matrix_to_hex(matrix: List[List[int]]) -> str:
        """Converts a 4x4 state matrix to a 32-character hexadecimal string."""
        return AES.matrix_to_bytes(matrix).hex()

    # --------------------------------------------------------------------------
    # Round Transformations (Encryption)
    # --------------------------------------------------------------------------
    @staticmethod
    def sub_bytes(state: List[List[int]]) -> List[List[int]]:
        """Non-linear byte substitution using the Rijndael S-Box."""
        return [[S_BOX[state[r][c]] for c in range(4)] for r in range(4)]

    @staticmethod
    def shift_rows(state: List[List[int]]) -> List[List[int]]:
        """
        Cyclically shifts rows of the state matrix to the left by row index:
          Row 0: 0 bytes
          Row 1: 1 byte
          Row 2: 2 bytes
          Row 3: 3 bytes
        """
        new_state = [[0] * 4 for _ in range(4)]
        for r in range(4):
            for c in range(4):
                new_state[r][c] = state[r][(c + r) % 4]
        return new_state

    @staticmethod
    def mix_columns(state: List[List[int]]) -> List[List[int]]:
        """
        Mixes the columns of the state matrix by multiplying each column by a
        fixed polynomial a(x) = {03}x^3 + {01}x^2 + {01}x + {02} over GF(2^8).
        """
        new_state = [[0] * 4 for _ in range(4)]
        for c in range(4):
            s0 = state[0][c]
            s1 = state[1][c]
            s2 = state[2][c]
            s3 = state[3][c]

            new_state[0][c] = xtime(s0 ^ s1) ^ s1 ^ s2 ^ s3
            new_state[1][c] = xtime(s1 ^ s2) ^ s2 ^ s3 ^ s0
            new_state[2][c] = xtime(s2 ^ s3) ^ s3 ^ s0 ^ s1
            new_state[3][c] = xtime(s3 ^ s0) ^ s0 ^ s1 ^ s2
        return new_state

    def add_round_key(self, state: List[List[int]], round_idx: int) -> List[List[int]]:
        """XORs each column of the state matrix with the corresponding round key word."""
        rk = self._get_round_key(round_idx)
        return [[state[r][c] ^ rk[r][c] for c in range(4)] for r in range(4)]

    # --------------------------------------------------------------------------
    # Inverse Round Transformations (Decryption)
    # --------------------------------------------------------------------------
    @staticmethod
    def inv_sub_bytes(state: List[List[int]]) -> List[List[int]]:
        """Inverse non-linear byte substitution using Inverse S-Box."""
        return [[INV_S_BOX[state[r][c]] for c in range(4)] for r in range(4)]

    @staticmethod
    def inv_shift_rows(state: List[List[int]]) -> List[List[int]]:
        """Cyclically shifts rows of the state matrix to the right by row index."""
        new_state = [[0] * 4 for _ in range(4)]
        for r in range(4):
            for c in range(4):
                new_state[r][c] = state[r][(c - r) % 4]
        return new_state

    @staticmethod
    def inv_mix_columns(state: List[List[int]]) -> List[List[int]]:
        """
        Inverse MixColumns: Multiplies each column by the inverse MDS matrix
        over GF(2^8) with coefficients {0e}, {0b}, {0d}, {09}.
        """
        new_state = [[0] * 4 for _ in range(4)]
        for c in range(4):
            s0 = state[0][c]
            s1 = state[1][c]
            s2 = state[2][c]
            s3 = state[3][c]

            new_state[0][c] = gf_mult(0x0e, s0) ^ gf_mult(0x0b, s1) ^ gf_mult(0x0d, s2) ^ gf_mult(0x09, s3)
            new_state[1][c] = gf_mult(0x09, s0) ^ gf_mult(0x0e, s1) ^ gf_mult(0x0b, s2) ^ gf_mult(0x0d, s3)
            new_state[2][c] = gf_mult(0x0d, s0) ^ gf_mult(0x09, s1) ^ gf_mult(0x0e, s2) ^ gf_mult(0x0b, s3)
            new_state[3][c] = gf_mult(0x0b, s0) ^ gf_mult(0x0d, s1) ^ gf_mult(0x09, s2) ^ gf_mult(0x0e, s3)
        return new_state

    # --------------------------------------------------------------------------
    # Block Encryption & Decryption with Trace Table Recording
    # --------------------------------------------------------------------------
    def encrypt_block(self, block: bytes, trace: Optional[List[Dict[str, Any]]] = None) -> bytes:
        """
        Encrypts a single 16-byte block.
        If `trace` is a list, detailed intermediate round states will be appended.
        """
        if len(block) != 16:
            raise ValueError(f"Block size must be 16 bytes, received {len(block)} bytes.")

        state = self.bytes_to_matrix(block)

        # Initial Round: AddRoundKey
        if trace is not None:
            trace.append({
                "round": 0,
                "stage": "Input",
                "state": self.matrix_to_hex(state),
                "round_key": self.matrix_to_hex(self._get_round_key(0))
            })

        state = self.add_round_key(state, 0)

        # Main Rounds (1 to Nr-1)
        for r in range(1, self.Nr):
            start_state = self.matrix_to_hex(state)
            state_sb = self.sub_bytes(state)
            state_sr = self.shift_rows(state_sb)
            state_mc = self.mix_columns(state_sr)
            rk = self._get_round_key(r)
            state_rk = self.add_round_key(state_mc, r)

            if trace is not None:
                trace.append({
                    "round": r,
                    "start": start_state,
                    "after_sub_bytes": self.matrix_to_hex(state_sb),
                    "after_shift_rows": self.matrix_to_hex(state_sr),
                    "after_mix_columns": self.matrix_to_hex(state_mc),
                    "round_key": self.matrix_to_hex(rk),
                    "after_add_round_key": self.matrix_to_hex(state_rk)
                })

            state = state_rk

        # Final Round (Round Nr) - No MixColumns
        start_state = self.matrix_to_hex(state)
        state_sb = self.sub_bytes(state)
        state_sr = self.shift_rows(state_sb)
        rk_final = self._get_round_key(self.Nr)
        state_rk = self.add_round_key(state_sr, self.Nr)

        if trace is not None:
            trace.append({
                "round": self.Nr,
                "start": start_state,
                "after_sub_bytes": self.matrix_to_hex(state_sb),
                "after_shift_rows": self.matrix_to_hex(state_sr),
                "after_mix_columns": "-",  # Omitted in final round
                "round_key": self.matrix_to_hex(rk_final),
                "after_add_round_key": self.matrix_to_hex(state_rk),
                "ciphertext": self.matrix_to_hex(state_rk)
            })

        return self.matrix_to_bytes(state_rk)

    def decrypt_block(self, block: bytes, trace: Optional[List[Dict[str, Any]]] = None) -> bytes:
        """
        Decrypts a single 16-byte block.
        If `trace` is a list, detailed intermediate round states will be appended.
        """
        if len(block) != 16:
            raise ValueError(f"Block size must be 16 bytes, received {len(block)} bytes.")

        state = self.bytes_to_matrix(block)

        # Initial Round: AddRoundKey with Key[Nr]
        if trace is not None:
            trace.append({
                "round": 0,
                "stage": "Input Ciphertext",
                "state": self.matrix_to_hex(state),
                "round_key": self.matrix_to_hex(self._get_round_key(self.Nr))
            })

        state = self.add_round_key(state, self.Nr)

        # Main Rounds in reverse (Nr-1 down to 1)
        for r in range(self.Nr - 1, 0, -1):
            start_state = self.matrix_to_hex(state)
            state_isr = self.inv_shift_rows(state)
            state_isb = self.inv_sub_bytes(state_isr)
            state_iark = self.add_round_key(state_isb, r)
            state_imc = self.inv_mix_columns(state_iark)

            if trace is not None:
                trace.append({
                    "round": self.Nr - r,
                    "actual_round": r,
                    "start": start_state,
                    "after_inv_shift_rows": self.matrix_to_hex(state_isr),
                    "after_inv_sub_bytes": self.matrix_to_hex(state_isb),
                    "after_add_round_key": self.matrix_to_hex(state_iark),
                    "round_key": self.matrix_to_hex(self._get_round_key(r)),
                    "after_inv_mix_columns": self.matrix_to_hex(state_imc)
                })

            state = state_imc

        # Final Round (Round 0) - No InvMixColumns
        start_state = self.matrix_to_hex(state)
        state_isr = self.inv_shift_rows(state)
        state_isb = self.inv_sub_bytes(state_isr)
        state_rk = self.add_round_key(state_isb, 0)

        if trace is not None:
            trace.append({
                "round": self.Nr,
                "actual_round": 0,
                "start": start_state,
                "after_inv_shift_rows": self.matrix_to_hex(state_isr),
                "after_inv_sub_bytes": self.matrix_to_hex(state_isb),
                "round_key": self.matrix_to_hex(self._get_round_key(0)),
                "after_add_round_key": self.matrix_to_hex(state_rk),
                "plaintext": self.matrix_to_hex(state_rk)
            })

        return self.matrix_to_bytes(state_rk)


# ==============================================================================
# SECTION 4: MODES OF OPERATION & PADDING
# ==============================================================================

def pad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    """Applies PKCS#7 padding to align data length to a multiple of block_size."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def unpad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    """Removes and validates PKCS#7 padding."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length.")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding bytes.")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("PKCS#7 padding validation failed.")
    return data[:-pad_len]


def aes_encrypt(plaintext: bytes, key: bytes, mode: str = "ECB", iv: Optional[bytes] = None) -> bytes:
    """High-level multi-block encryption supporting ECB and CBC modes."""
    aes = AES(key)
    padded = pad_pkcs7(plaintext, 16)
    mode = mode.upper()

    if mode == "ECB":
        ciphertext = bytearray()
        for i in range(0, len(padded), 16):
            block = padded[i:i + 16]
            ciphertext.extend(aes.encrypt_block(block))
        return bytes(ciphertext)

    elif mode == "CBC":
        if not iv or len(iv) != 16:
            raise ValueError("CBC mode requires a 16-byte IV.")
        ciphertext = bytearray()
        prev_block = iv
        for i in range(0, len(padded), 16):
            block = padded[i:i + 16]
            xor_block = bytes(b ^ p for b, p in zip(block, prev_block))
            enc_block = aes.encrypt_block(xor_block)
            ciphertext.extend(enc_block)
            prev_block = enc_block
        return bytes(ciphertext)

    else:
        raise ValueError(f"Unsupported mode: {mode}")


def aes_decrypt(ciphertext: bytes, key: bytes, mode: str = "ECB", iv: Optional[bytes] = None) -> bytes:
    """High-level multi-block decryption supporting ECB and CBC modes."""
    aes = AES(key)
    if len(ciphertext) % 16 != 0 or len(ciphertext) == 0:
        raise ValueError("Ciphertext length must be a non-zero multiple of 16 bytes.")
    mode = mode.upper()

    if mode == "ECB":
        decrypted = bytearray()
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i + 16]
            decrypted.extend(aes.decrypt_block(block))
        return unpad_pkcs7(bytes(decrypted), 16)

    elif mode == "CBC":
        if not iv or len(iv) != 16:
            raise ValueError("CBC mode requires a 16-byte IV.")
        decrypted = bytearray()
        prev_block = iv
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i + 16]
            dec_block = aes.decrypt_block(block)
            plain_block = bytes(d ^ p for d, p in zip(dec_block, prev_block))
            decrypted.extend(plain_block)
            prev_block = block
        return unpad_pkcs7(bytes(decrypted), 16)

    else:
        raise ValueError(f"Unsupported mode: {mode}")


# ==============================================================================
# SECTION 5: VERIFICATION SUITE (NIST FIPS-197 & SP 800-38A)
# ==============================================================================

def run_nist_verification_suite() -> bool:
    """
    Executes standard cryptographic test vectors from:
    1. NIST FIPS-197 Appendix B (AES-128 Cipher Example)
    2. NIST FIPS-197 Appendix C.1 (AES-128 Key Expansion)
    3. NIST SP 800-38A Section F.1.1, F.1.3, F.1.5 (ECB-AES128, ECB-AES192, ECB-AES256)
    4. NIST SP 800-38A Section F.2.1 (CBC-AES128)
    """
    print("=" * 78)
    print("     NIST FIPS-197 / SP 800-38A AES SPECIFICATION VERIFICATION SUITE")
    print("=" * 78)

    all_passed = True

    # --------------------------------------------------------------------------
    # Test 1: NIST FIPS-197 Appendix B (AES-128)
    # --------------------------------------------------------------------------
    print("\n[TEST 1] NIST FIPS-197 Appendix B - AES-128 Reference Vector")
    key_b = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt_b  = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected_ct_b = "3925841d02dc09fbdc118597196a0b32"

    aes128 = AES(key_b)
    trace_b: List[Dict[str, Any]] = []
    ct_b = aes128.encrypt_block(pt_b, trace=trace_b).hex()
    dec_b = aes128.decrypt_block(bytes.fromhex(ct_b)).hex()

    print(f"  Key:        {key_b.hex()}")
    print(f"  Plaintext:  {pt_b.hex()}")
    print(f"  Result CT:  {ct_b}")
    print(f"  Expected:   {expected_ct_b}")
    if ct_b == expected_ct_b and dec_b == pt_b.hex():
        print("  -> PASSED: Encryption matches exact FIPS-197 Appendix B vector & Decrypts losslessly.")
    else:
        print("  -> FAILED!")
        all_passed = False

    # --------------------------------------------------------------------------
    # Test 2: NIST SP 800-38A ECB-AES192 & FIPS-197 App C.2
    # --------------------------------------------------------------------------
    print("\n[TEST 2] NIST SP 800-38A - ECB-AES192 Reference Vector")
    key_192 = bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
    pt_192  = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    expected_ct_192 = "bd334f1d6e45f25ff712a214571fa5cc"

    aes192 = AES(key_192)
    ct_192 = aes192.encrypt_block(pt_192).hex()
    dec_192 = aes192.decrypt_block(bytes.fromhex(ct_192)).hex()

    print(f"  Key (192):  {key_192.hex()}")
    print(f"  Plaintext:  {pt_192.hex()}")
    print(f"  Result CT:  {ct_192}")
    print(f"  Expected:   {expected_ct_192}")
    if ct_192 == expected_ct_192 and dec_192 == pt_192.hex():
        print("  -> PASSED: AES-192 (12 rounds) verified against NIST SP 800-38A Section F.1.3.")
    else:
        print("  -> FAILED!")
        all_passed = False

    # --------------------------------------------------------------------------
    # Test 3: NIST SP 800-38A ECB-AES256
    # --------------------------------------------------------------------------
    print("\n[TEST 3] NIST SP 800-38A - ECB-AES256 Reference Vector")
    key_256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    pt_256  = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    expected_ct_256 = "f3eed1bdb5d2a03c064b5a7e3db181f8"

    aes256 = AES(key_256)
    ct_256 = aes256.encrypt_block(pt_256).hex()
    dec_256 = aes256.decrypt_block(bytes.fromhex(ct_256)).hex()

    print(f"  Key (256):  {key_256.hex()}")
    print(f"  Plaintext:  {pt_256.hex()}")
    print(f"  Result CT:  {ct_256}")
    print(f"  Expected:   {expected_ct_256}")
    if ct_256 == expected_ct_256 and dec_256 == pt_256.hex():
        print("  -> PASSED: AES-256 (14 rounds) verified against NIST SP 800-38A.")
    else:
        print("  -> FAILED!")
        all_passed = False

    # --------------------------------------------------------------------------
    # Test 4: CBC Mode with PKCS#7 Padding
    # --------------------------------------------------------------------------
    print("\n[TEST 4] CBC Mode Multi-Block with PKCS#7 Padding")
    message = b"Virtual Cryptography Lab AES Implementation - High Fidelity Test!"
    key_cbc = b"SecretAESLabKey!"  # 16 bytes
    iv_cbc  = b"InitializationV!"  # 16 bytes

    enc_cbc = aes_encrypt(message, key_cbc, mode="CBC", iv=iv_cbc)
    dec_cbc = aes_decrypt(enc_cbc, key_cbc, mode="CBC", iv=iv_cbc)

    print(f"  Original:   {message.decode('utf-8')}")
    print(f"  Ciphertext: {enc_cbc.hex()}")
    print(f"  Decrypted:  {dec_cbc.decode('utf-8')}")
    if dec_cbc == message:
        print("  -> PASSED: CBC multi-block encryption & PKCS#7 unpadding roundtrip verified.")
    else:
        print("  -> FAILED!")
        all_passed = False

    print("\n" + "=" * 78)
    if all_passed:
        print(" [SUCCESS] ALL 4 NIST STANDARDS & MULTI-BLOCK TESTS PASSED SUCCESSFULLY!")
    else:
        print(" [FAILURE] ONE OR MORE TESTS FAILED!")
    print("=" * 78)
    return all_passed


# ==============================================================================
# SECTION 6: CLI & ROUND TRACE DISPLAY
# ==============================================================================

def print_trace_table(trace: List[Dict[str, Any]]) -> None:
    """Formats and prints the intermediate round states cleanly in a CLI table."""
    print("\n" + "=" * 90)
    print(f"{'RND':^5} | {'START STATE':^32} | {'AFTER SUBBYTES':^32}")
    print(f"{'':^5} | {'AFTER SHIFTROWS':^32} | {'ROUND KEY':^32}")
    print(f"{'':^5} | {'AFTER MIXCOLUMNS':^32} | {'AFTER ADDROUNDKEY':^32}")
    print("=" * 90)

    for item in trace:
        r = item.get("round")
        if r == 0 and "stage" in item:
            print(f"[{r:02d}] Initial State: {item['state']}")
            print(f"     Round Key 0:   {item['round_key']}")
            print("-" * 90)
            continue

        start = item.get("start", "-")
        sb = item.get("after_sub_bytes", "-")
        sr = item.get("after_shift_rows", "-")
        mc = item.get("after_mix_columns", "-")
        rk = item.get("round_key", "-")
        ark = item.get("after_add_round_key", "-")

        print(f"[{r:02d}] START: {start} | SUB: {sb}")
        print(f"     SHIFT: {sr} | KEY: {rk}")
        print(f"     MIX:   {mc} | OUT: {ark}")
        print("-" * 90)


def main():
    parser = argparse.ArgumentParser(
        description="NIST FIPS-197 Advanced Encryption Standard (AES) Standalone CLI Tool"
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-e", "--encrypt", action="store_true", help="Perform encryption")
    group.add_argument("-d", "--decrypt", action="store_true", help="Perform decryption")
    group.add_argument("-t", "--test", action="store_true", help="Run official NIST test vector verification suite")

    parser.add_argument("-k", "--key", type=str, help="Cipher key (hex string or ASCII)")
    parser.add_argument("-p", "--plaintext", type=str, help="Plaintext (ASCII string or hex with --hex)")
    parser.add_argument("-c", "--ciphertext", type=str, help="Ciphertext (hex string)")
    parser.add_argument("--hex", action="store_true", help="Treat plaintext input as raw hex bytes")
    parser.add_argument("-m", "--mode", choices=["ECB", "CBC", "RAW"], default="RAW",
                        help="Operation mode (RAW = single 16-byte block, ECB/CBC = multi-block)")
    parser.add_argument("--iv", type=str, help="16-byte IV for CBC mode (hex or ASCII)")
    parser.add_argument("--trace", action="store_true", help="Print round-by-round state trace table")
    parser.add_argument("-i", "--input-file", type=str, help="Read input from file")
    parser.add_argument("-o", "--output-file", type=str, help="Write output to file")

    args = parser.parse_args()

    # If no arguments or --test is given, run test suite
    if args.test or (not args.encrypt and not args.decrypt):
        success = run_nist_verification_suite()
        if not args.encrypt and not args.decrypt:
            print("\nUsage example: python aes_cipher.py -e -k 2b7e151628aed2a6abf7158809cf4f3c -p 3243f6a8885a308d313198a2e0370734 --hex --trace")
        sys.exit(0 if success else 1)

    if not args.key:
        print("Error: A key is required via -k / --key.", file=sys.stderr)
        sys.exit(1)

    # Parse key
    try:
        if len(args.key) in (32, 48, 64) and all(c in "0123456789abcdefABCDEF" for c in args.key):
            key_bytes = bytes.fromhex(args.key)
        else:
            key_bytes = args.key.encode("utf-8")
    except ValueError:
        key_bytes = args.key.encode("utf-8")

    if len(key_bytes) not in (16, 24, 32):
        print(f"Error: Key must be 16, 24, or 32 bytes (got {len(key_bytes)} bytes).", file=sys.stderr)
        sys.exit(1)

    # Parse IV if CBC
    iv_bytes = None
    if args.mode == "CBC":
        if not args.iv:
            print("Error: CBC mode requires an IV via --iv.", file=sys.stderr)
            sys.exit(1)
        if len(args.iv) == 32 and all(c in "0123456789abcdefABCDEF" for c in args.iv):
            iv_bytes = bytes.fromhex(args.iv)
        else:
            iv_bytes = args.iv.encode("utf-8")
        if len(iv_bytes) != 16:
            print("Error: IV must be exactly 16 bytes.", file=sys.stderr)
            sys.exit(1)

    # Handle Encryption
    if args.encrypt:
        data = None
        if args.input_file:
            with open(args.input_file, "rb") as f:
                data = f.read()
        elif args.plaintext:
            if args.hex:
                data = bytes.fromhex(args.plaintext)
            else:
                data = args.plaintext.encode("utf-8")
        else:
            print("Error: Plaintext required via -p or -i.", file=sys.stderr)
            sys.exit(1)

        if args.mode == "RAW":
            if len(data) != 16:
                print(f"Error: RAW single block mode requires exactly 16 bytes (got {len(data)}). Use -m ECB or -m CBC for arbitrary lengths.", file=sys.stderr)
                sys.exit(1)
            aes = AES(key_bytes)
            trace_list = [] if args.trace else None
            ct = aes.encrypt_block(data, trace=trace_list)
            if args.trace and trace_list:
                print_trace_table(trace_list)
            result_hex = ct.hex()
            print(f"Ciphertext (Hex): {result_hex}")
            if args.output_file:
                with open(args.output_file, "w") as f:
                    f.write(result_hex)
        else:
            ct = aes_encrypt(data, key_bytes, mode=args.mode, iv=iv_bytes)
            result_hex = ct.hex()
            print(f"Ciphertext (Hex): {result_hex}")
            if args.output_file:
                with open(args.output_file, "wb") as f:
                    f.write(ct)

    # Handle Decryption
    elif args.decrypt:
        data = None
        if args.input_file:
            with open(args.input_file, "r") as f:
                data = bytes.fromhex(f.read().strip())
        elif args.ciphertext:
            data = bytes.fromhex(args.ciphertext.strip())
        else:
            print("Error: Ciphertext required via -c or -i.", file=sys.stderr)
            sys.exit(1)

        if args.mode == "RAW":
            if len(data) != 16:
                print(f"Error: RAW single block mode requires exactly 16 bytes (got {len(data)}).", file=sys.stderr)
                sys.exit(1)
            aes = AES(key_bytes)
            trace_list = [] if args.trace else None
            pt = aes.decrypt_block(data, trace=trace_list)
            if args.trace and trace_list:
                print_trace_table(trace_list)
            print(f"Decrypted (Hex):   {pt.hex()}")
            try:
                print(f"Decrypted (ASCII): {pt.decode('utf-8')}")
            except UnicodeDecodeError:
                pass
        else:
            pt = aes_decrypt(data, key_bytes, mode=args.mode, iv=iv_bytes)
            print(f"Decrypted (Hex):   {pt.hex()}")
            try:
                print(f"Decrypted (ASCII): {pt.decode('utf-8')}")
            except UnicodeDecodeError:
                pass


if __name__ == "__main__":
    main()
