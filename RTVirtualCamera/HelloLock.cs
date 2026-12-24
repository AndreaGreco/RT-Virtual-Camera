using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace RTVirtualCamera
{
    // Must match HelloStatus in RTCamNative/HelloKey.cpp.
    public enum HelloStatus
    {
        Ok = 0,
        Canceled = 1,
        Unavailable = 2,
        KeyLost = 3,
        Failed = 4,
    }

    // Optional Windows Hello layer over the saved source URLs (Settings.WindowsHello, off by
    // default): the URLs are encrypted with AES-GCM under a key derived from a Windows Hello
    // signature, and the result is still wrapped with DPAPI. The key is obtained once per run
    // (one prompt) and kept in memory, so later saves don't prompt again.
    internal static class HelloLock
    {
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private static readonly byte[] KeyInfo = Encoding.ASCII.GetBytes("RTVirtualCamera saved addresses v1");

        private static byte[] _key;

        internal sealed class Urls
        {
            public string Last { get; set; }
            public List<string> Recent { get; set; } = new List<string>();
        }

        internal static bool IsUnlocked => _key != null;

        internal static void Forget() => _key = null;

        internal static byte[] NewChallenge() => RandomNumberGenerator.GetBytes(32);

        // Shows the Windows Hello prompt; the native call blocks, so it runs on a worker.
        internal static async Task<HelloStatus> UnlockAsync(byte[] challenge, bool createKey)
        {
            byte[] signature = new byte[1024];
            uint length = 0;
            HelloStatus status = await Task.Run(() => (HelloStatus)VCam_HelloSign(
                challenge, (uint)challenge.Length, createKey ? 1 : 0,
                signature, (uint)signature.Length, out length));
            if (status == HelloStatus.Ok)
                _key = HKDF.DeriveKey(HashAlgorithmName.SHA256, signature.AsSpan(0, (int)length).ToArray(), 32, challenge, KeyInfo);
            CryptographicOperations.ZeroMemory(signature);
            return status;
        }

        internal static Task DeleteKeyAsync()
        {
            Forget();
            return Task.Run(() => VCam_HelloDeleteKey());
        }

        // Null if encryption fails; the caller then keeps what was saved before.
        internal static string Encrypt(Urls urls)
        {
            byte[] plain = JsonSerializer.SerializeToUtf8Bytes(urls);
            byte[] sealedData = new byte[NonceSize + TagSize + plain.Length];
            RandomNumberGenerator.Fill(sealedData.AsSpan(0, NonceSize));
            using (var aes = new AesGcm(_key, TagSize))
            {
                aes.Encrypt(
                    sealedData.AsSpan(0, NonceSize), plain,
                    sealedData.AsSpan(NonceSize + TagSize), sealedData.AsSpan(NonceSize, TagSize));
            }
            return ProtectedUrl.Protect(Convert.ToBase64String(sealedData));
        }

        // Null if the data can't be decrypted with the current key.
        internal static Urls Decrypt(string stored)
        {
            try
            {
                byte[] sealedData = Convert.FromBase64String(ProtectedUrl.Unprotect(stored) ?? string.Empty);
                if (sealedData.Length < NonceSize + TagSize)
                    return null;

                byte[] plain = new byte[sealedData.Length - NonceSize - TagSize];
                using (var aes = new AesGcm(_key, TagSize))
                {
                    aes.Decrypt(
                        sealedData.AsSpan(0, NonceSize), sealedData.AsSpan(NonceSize + TagSize),
                        sealedData.AsSpan(NonceSize, TagSize), plain);
                }
                return JsonSerializer.Deserialize<Urls>(plain);
            }
            catch (Exception ex) when (ex is CryptographicException || ex is FormatException || ex is JsonException)
            {
                return null;
            }
        }

        [DllImport("RTCamNative.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int VCam_HelloSign(
            byte[] challenge, uint challengeLen, int createKey,
            [Out] byte[] signature, uint capacity, out uint signatureLen);

        [DllImport("RTCamNative.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void VCam_HelloDeleteKey();
    }
}
