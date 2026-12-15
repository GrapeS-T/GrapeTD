using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using Sse2 = System.Runtime.Intrinsics.X86.Sse2;
using X86Aes = System.Runtime.Intrinsics.X86.Aes;

namespace GrapeTD.Crypto;

/// <summary>
/// AES-256 in infinite garble extension mode over complete 16-byte blocks.
/// The caller owns the <see cref="Aes"/> instance and its key; this type only performs the
/// block chaining. Output may be the same buffer as input (in-place operation).
/// </summary>
public static class AesIge
{
    /// <summary>Encrypts complete blocks from <paramref name="plaintext"/> into <paramref name="ciphertext"/>.</summary>
    /// <param name="aes">An AES instance with a 256-bit key.</param>
    /// <param name="plaintext">A non-empty whole number of 16-byte blocks.</param>
    /// <param name="ciphertext">At least as long as <paramref name="plaintext"/>; may be the same buffer.</param>
    /// <param name="iv">Two 16-byte chaining values, the first used for ciphertext and the second for plaintext.</param>
    public static void Encrypt(Aes aes, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        Validate(aes, plaintext.Length, ciphertext.Length, iv);
        if (X86Aes.IsSupported && Sse2.IsSupported)
        {
            byte[] key = aes.Key;
            try { EncryptAesNi(key, plaintext, ciphertext, iv); }
            finally { CryptographicOperations.ZeroMemory(key); }
            return;
        }
        if (ArmAes.IsSupported)
        {
            byte[] key = aes.Key;
            try { EncryptArmAes(key, plaintext, ciphertext, iv); }
            finally { CryptographicOperations.ZeroMemory(key); }
            return;
        }
        EncryptSoftware(aes, plaintext, ciphertext, iv);
    }

    /// <summary>Encrypts complete blocks using a raw 32-byte AES-256 key.</summary>
    public static void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        ValidateRaw(key, plaintext.Length, ciphertext.Length, iv);
        if (X86Aes.IsSupported && Sse2.IsSupported)
        {
            EncryptAesNi(key, plaintext, ciphertext, iv);
            return;
        }
        if (ArmAes.IsSupported)
        {
            EncryptArmAes(key, plaintext, ciphertext, iv);
            return;
        }
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key.ToArray();
        EncryptSoftware(aes, plaintext, ciphertext, iv);
    }

    /// <summary>Decrypts complete blocks from <paramref name="ciphertext"/> into <paramref name="plaintext"/>.</summary>
    /// <param name="aes">An AES instance with a 256-bit key.</param>
    /// <param name="ciphertext">A non-empty whole number of 16-byte blocks.</param>
    /// <param name="plaintext">At least as long as <paramref name="ciphertext"/>; may be the same buffer.</param>
    /// <param name="iv">Two 16-byte chaining values, the first used for ciphertext and the second for plaintext.</param>
    public static void Decrypt(Aes aes, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        Validate(aes, ciphertext.Length, plaintext.Length, iv);
        if (X86Aes.IsSupported && Sse2.IsSupported)
        {
            byte[] key = aes.Key;
            try { DecryptAesNi(key, ciphertext, plaintext, iv); }
            finally { CryptographicOperations.ZeroMemory(key); }
            return;
        }
        if (ArmAes.IsSupported)
        {
            byte[] key = aes.Key;
            try { DecryptArmAes(key, ciphertext, plaintext, iv); }
            finally { CryptographicOperations.ZeroMemory(key); }
            return;
        }
        DecryptSoftware(aes, ciphertext, plaintext, iv);
    }

    /// <summary>Decrypts complete blocks using a raw 32-byte AES-256 key.</summary>
    public static void Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        ValidateRaw(key, ciphertext.Length, plaintext.Length, iv);
        if (X86Aes.IsSupported && Sse2.IsSupported)
        {
            DecryptAesNi(key, ciphertext, plaintext, iv);
            return;
        }
        if (ArmAes.IsSupported)
        {
            DecryptArmAes(key, ciphertext, plaintext, iv);
            return;
        }
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key.ToArray();
        DecryptSoftware(aes, ciphertext, plaintext, iv);
    }

    private static void EncryptAesNi(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        Span<Vector128<byte>> rk = stackalloc Vector128<byte>[15];
        try
        {
            ExpandEncryptKeys(key, rk);
            ref byte srcRef = ref MemoryMarshal.GetReference(plaintext);
            ref byte dstRef = ref MemoryMarshal.GetReference(ciphertext);
            ref byte ivRef = ref MemoryMarshal.GetReference(iv);
            var prevCipher = Vector128.LoadUnsafe(ref ivRef, 0);
            var prevPlain = Vector128.LoadUnsafe(ref ivRef, 16);

            for (int offset = 0; offset < plaintext.Length; offset += 16)
            {
                var plain = Vector128.LoadUnsafe(ref srcRef, (nuint)offset);
                var state = (plain ^ prevCipher) ^ rk[0];
                state = X86Aes.Encrypt(state, rk[1]);
                state = X86Aes.Encrypt(state, rk[2]);
                state = X86Aes.Encrypt(state, rk[3]);
                state = X86Aes.Encrypt(state, rk[4]);
                state = X86Aes.Encrypt(state, rk[5]);
                state = X86Aes.Encrypt(state, rk[6]);
                state = X86Aes.Encrypt(state, rk[7]);
                state = X86Aes.Encrypt(state, rk[8]);
                state = X86Aes.Encrypt(state, rk[9]);
                state = X86Aes.Encrypt(state, rk[10]);
                state = X86Aes.Encrypt(state, rk[11]);
                state = X86Aes.Encrypt(state, rk[12]);
                state = X86Aes.Encrypt(state, rk[13]);
                var cipher = X86Aes.EncryptLast(state, rk[14]) ^ prevPlain;
                cipher.StoreUnsafe(ref dstRef, (nuint)offset);
                prevPlain = plain;
                prevCipher = cipher;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rk));
        }
    }

    private static void DecryptAesNi(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        Span<Vector128<byte>> ek = stackalloc Vector128<byte>[15];
        Span<Vector128<byte>> dk = stackalloc Vector128<byte>[15];
        try
        {
            ExpandEncryptKeys(key, ek);
            dk[0] = ek[14];
            for (int i = 1; i < 14; ++i)
                dk[i] = X86Aes.InverseMixColumns(ek[14 - i]);
            dk[14] = ek[0];

            ref byte srcRef = ref MemoryMarshal.GetReference(ciphertext);
            ref byte dstRef = ref MemoryMarshal.GetReference(plaintext);
            ref byte ivRef = ref MemoryMarshal.GetReference(iv);
            var prevCipher = Vector128.LoadUnsafe(ref ivRef, 0);
            var prevPlain = Vector128.LoadUnsafe(ref ivRef, 16);

            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                var cipher = Vector128.LoadUnsafe(ref srcRef, (nuint)offset);
                var state = (cipher ^ prevPlain) ^ dk[0];
                state = X86Aes.Decrypt(state, dk[1]);
                state = X86Aes.Decrypt(state, dk[2]);
                state = X86Aes.Decrypt(state, dk[3]);
                state = X86Aes.Decrypt(state, dk[4]);
                state = X86Aes.Decrypt(state, dk[5]);
                state = X86Aes.Decrypt(state, dk[6]);
                state = X86Aes.Decrypt(state, dk[7]);
                state = X86Aes.Decrypt(state, dk[8]);
                state = X86Aes.Decrypt(state, dk[9]);
                state = X86Aes.Decrypt(state, dk[10]);
                state = X86Aes.Decrypt(state, dk[11]);
                state = X86Aes.Decrypt(state, dk[12]);
                state = X86Aes.Decrypt(state, dk[13]);
                var plain = X86Aes.DecryptLast(state, dk[14]) ^ prevCipher;
                plain.StoreUnsafe(ref dstRef, (nuint)offset);
                prevCipher = cipher;
                prevPlain = plain;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(ek));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(dk));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void ExpandEncryptKeys(ReadOnlySpan<byte> key, Span<Vector128<byte>> rk)
    {
        ref byte keyRef = ref MemoryMarshal.GetReference(key);
        var t1 = Vector128.LoadUnsafe(ref keyRef, 0);
        var t3 = Vector128.LoadUnsafe(ref keyRef, 16);
        rk[0] = t1;
        rk[1] = t3;

        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x01)); rk[2] = t1;
        t3 = KeygenAssist2(t1, t3); rk[3] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x02)); rk[4] = t1;
        t3 = KeygenAssist2(t1, t3); rk[5] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x04)); rk[6] = t1;
        t3 = KeygenAssist2(t1, t3); rk[7] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x08)); rk[8] = t1;
        t3 = KeygenAssist2(t1, t3); rk[9] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x10)); rk[10] = t1;
        t3 = KeygenAssist2(t1, t3); rk[11] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x20)); rk[12] = t1;
        t3 = KeygenAssist2(t1, t3); rk[13] = t3;
        t1 = KeygenAssist1(t1, X86Aes.KeygenAssist(t3, 0x40)); rk[14] = t1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> KeygenAssist1(Vector128<byte> t1, Vector128<byte> t2)
    {
        t2 = Sse2.Shuffle(t2.AsInt32(), 0xFF).AsByte();
        var t4 = Sse2.ShiftLeftLogical128BitLane(t1, 4);
        t1 ^= t4;
        t4 = Sse2.ShiftLeftLogical128BitLane(t4, 4);
        t1 ^= t4;
        t4 = Sse2.ShiftLeftLogical128BitLane(t4, 4);
        t1 ^= t4;
        return t1 ^ t2;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> KeygenAssist2(Vector128<byte> t1, Vector128<byte> t3)
    {
        var t4 = X86Aes.KeygenAssist(t1, 0x00);
        var t2 = Sse2.Shuffle(t4.AsInt32(), 0xAA).AsByte();
        var shifted = Sse2.ShiftLeftLogical128BitLane(t3, 4);
        t3 ^= shifted;
        shifted = Sse2.ShiftLeftLogical128BitLane(shifted, 4);
        t3 ^= shifted;
        shifted = Sse2.ShiftLeftLogical128BitLane(shifted, 4);
        t3 ^= shifted;
        return t3 ^ t2;
    }

    private static void EncryptArmAes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        Span<Vector128<byte>> rk = stackalloc Vector128<byte>[15];
        try
        {
            ExpandEncryptKeysPortable(key, rk);
            ref byte srcRef = ref MemoryMarshal.GetReference(plaintext);
            ref byte dstRef = ref MemoryMarshal.GetReference(ciphertext);
            ref byte ivRef = ref MemoryMarshal.GetReference(iv);
            var prevCipher = Vector128.LoadUnsafe(ref ivRef, 0);
            var prevPlain = Vector128.LoadUnsafe(ref ivRef, 16);

            for (int offset = 0; offset < plaintext.Length; offset += 16)
            {
                var plain = Vector128.LoadUnsafe(ref srcRef, (nuint)offset);
                var state = plain ^ prevCipher;
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[0]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[1]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[2]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[3]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[4]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[5]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[6]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[7]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[8]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[9]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[10]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[11]));
                state = ArmAes.MixColumns(ArmAes.Encrypt(state, rk[12]));
                state = ArmAes.Encrypt(state, rk[13]);
                var cipher = (state ^ rk[14]) ^ prevPlain;
                cipher.StoreUnsafe(ref dstRef, (nuint)offset);
                prevPlain = plain;
                prevCipher = cipher;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rk));
        }
    }

    private static void DecryptArmAes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        Span<Vector128<byte>> ek = stackalloc Vector128<byte>[15];
        Span<Vector128<byte>> dk = stackalloc Vector128<byte>[15];
        try
        {
            ExpandEncryptKeysPortable(key, ek);
            dk[0] = ek[14];
            for (int i = 1; i < 14; ++i)
                dk[i] = ArmAes.InverseMixColumns(ek[14 - i]);
            dk[14] = ek[0];

            ref byte srcRef = ref MemoryMarshal.GetReference(ciphertext);
            ref byte dstRef = ref MemoryMarshal.GetReference(plaintext);
            ref byte ivRef = ref MemoryMarshal.GetReference(iv);
            var prevCipher = Vector128.LoadUnsafe(ref ivRef, 0);
            var prevPlain = Vector128.LoadUnsafe(ref ivRef, 16);

            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                var cipher = Vector128.LoadUnsafe(ref srcRef, (nuint)offset);
                var state = cipher ^ prevPlain;
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[0]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[1]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[2]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[3]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[4]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[5]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[6]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[7]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[8]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[9]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[10]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[11]));
                state = ArmAes.InverseMixColumns(ArmAes.Decrypt(state, dk[12]));
                state = ArmAes.Decrypt(state, dk[13]);
                var plain = (state ^ dk[14]) ^ prevCipher;
                plain.StoreUnsafe(ref dstRef, (nuint)offset);
                prevCipher = cipher;
                prevPlain = plain;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(ek));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(dk));
        }
    }

    private static ReadOnlySpan<byte> AesSBox =>
    [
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
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ];

    private static ReadOnlySpan<byte> Rcon => [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint SubWord(uint word)
    {
        ReadOnlySpan<byte> sbox = AesSBox;
        return (uint)sbox[(int)(word & 0xFF)]
            | ((uint)sbox[(int)((word >> 8) & 0xFF)] << 8)
            | ((uint)sbox[(int)((word >> 16) & 0xFF)] << 16)
            | ((uint)sbox[(int)(word >> 24)] << 24);
    }

    internal static void ExpandEncryptKeysPortable(ReadOnlySpan<byte> key, Span<Vector128<byte>> rk)
    {
        Span<uint> w = stackalloc uint[60];
        try
        {
            for (int i = 0; i < 8; i++)
                w[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4, 4));
            ReadOnlySpan<byte> rcon = Rcon;
            for (int i = 8; i < 60; i++)
            {
                uint temp = w[i - 1];
                if ((i & 7) == 0)
                    temp = SubWord(BitOperations.RotateRight(temp, 8)) ^ rcon[(i >> 3) - 1];
                else if ((i & 7) == 4)
                    temp = SubWord(temp);
                w[i] = w[i - 8] ^ temp;
            }
            for (int r = 0; r < 15; r++)
                rk[r] = Vector128.Create(w[r * 4], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3]).AsByte();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(w));
        }
    }

    internal static void EncryptSoftware(Aes aes, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();
        byte[] previousCipher = new byte[16];
        byte[] previousPlain = new byte[16];
        byte[] currentPlain = new byte[16];
        byte[] block = new byte[16];
        byte[] outBlock = new byte[16];
        iv[..16].CopyTo(previousCipher);
        iv[16..].CopyTo(previousPlain);
        try
        {
            for (int offset = 0; offset < plaintext.Length; offset += 16)
            {
                plaintext.Slice(offset, 16).CopyTo(currentPlain);
                for (int i = 0; i < 16; ++i)
                    block[i] = (byte)(currentPlain[i] ^ previousCipher[i]);

                encryptor.TransformBlock(block, 0, 16, outBlock, 0);
                var output = ciphertext.Slice(offset, 16);
                for (int i = 0; i < 16; ++i)
                    output[i] = (byte)(outBlock[i] ^ previousPlain[i]);

                Buffer.BlockCopy(currentPlain, 0, previousPlain, 0, 16);
                output.CopyTo(previousCipher);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(previousCipher);
            CryptographicOperations.ZeroMemory(previousPlain);
            CryptographicOperations.ZeroMemory(currentPlain);
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(outBlock);
        }
    }

    internal static void DecryptSoftware(Aes aes, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var decryptor = aes.CreateDecryptor();
        byte[] previousCipher = new byte[16];
        byte[] previousPlain = new byte[16];
        byte[] currentCipher = new byte[16];
        byte[] block = new byte[16];
        byte[] outBlock = new byte[16];
        iv[..16].CopyTo(previousCipher);
        iv[16..].CopyTo(previousPlain);
        try
        {
            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                ciphertext.Slice(offset, 16).CopyTo(currentCipher);
                for (int i = 0; i < 16; ++i)
                    block[i] = (byte)(currentCipher[i] ^ previousPlain[i]);

                decryptor.TransformBlock(block, 0, 16, outBlock, 0);
                var output = plaintext.Slice(offset, 16);
                for (int i = 0; i < 16; ++i)
                    output[i] = (byte)(outBlock[i] ^ previousCipher[i]);

                Buffer.BlockCopy(currentCipher, 0, previousCipher, 0, 16);
                output.CopyTo(previousPlain);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(previousCipher);
            CryptographicOperations.ZeroMemory(previousPlain);
            CryptographicOperations.ZeroMemory(currentCipher);
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(outBlock);
        }
    }

    private static void Validate(Aes aes, int inputLength, int outputLength, ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(aes);
        if (aes.BlockSize != 128)
            throw new ArgumentException("AES-IGE requires a 128-bit block size.", nameof(aes));
        if (aes.KeySize != 256)
            throw new ArgumentException("AES-IGE requires a 256-bit key.", nameof(aes));
        ValidateLengths(inputLength, outputLength, iv);
    }

    private static void ValidateRaw(ReadOnlySpan<byte> key, int inputLength, int outputLength, ReadOnlySpan<byte> iv)
    {
        if (key.Length != 32)
            throw new ArgumentException("AES-IGE requires a 256-bit key.", nameof(key));
        ValidateLengths(inputLength, outputLength, iv);
    }

    private static void ValidateLengths(int inputLength, int outputLength, ReadOnlySpan<byte> iv)
    {
        if (iv.Length != 32)
            throw new ArgumentException("AES-IGE requires a 32-byte initialization vector.", nameof(iv));
        if (inputLength == 0 || (inputLength & 15) != 0)
            throw new ArgumentException("AES-IGE input must be a non-empty whole number of 16-byte blocks.");
        if (outputLength < inputLength)
            throw new ArgumentException("AES-IGE output is shorter than its input.");
    }
}
