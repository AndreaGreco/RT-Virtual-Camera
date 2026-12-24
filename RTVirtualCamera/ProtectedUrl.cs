using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RTVirtualCamera
{
    // Source URLs can carry the camera's user name and password, so settings.json stores
    // them encrypted with DPAPI (CurrentUser: only this Windows account can read them back)
    // as "dpapi:<base64>". Plaintext values written by older versions are still accepted;
    // FoundPlaintext tells Settings.Load to rewrite the file.
    internal static class ProtectedUrl
    {
        private const string Prefix = "dpapi:";

        internal static bool FoundPlaintext { get; set; }

        // Null if encryption fails: the URL is then not saved, rather than saved in clear.
        internal static string Protect(string url)
        {
            try
            {
                byte[] data = ProtectedData.Protect(
                    Encoding.UTF8.GetBytes(url), null, DataProtectionScope.CurrentUser);
                return Prefix + Convert.ToBase64String(data);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        // Null if the value can't be decrypted (e.g. settings.json copied from another
        // user or PC): only that URL is lost, not the rest of the settings.
        internal static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored))
                return null;

            if (!stored.StartsWith(Prefix, StringComparison.Ordinal))
            {
                FoundPlaintext = true;
                return stored;
            }

            try
            {
                byte[] data = ProtectedData.Unprotect(
                    Convert.FromBase64String(stored.Substring(Prefix.Length)),
                    null, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(data);
            }
            catch (Exception ex) when (ex is CryptographicException || ex is FormatException)
            {
                return null;
            }
        }
    }

    internal sealed class ProtectedUriConverter : JsonConverter<Uri>
    {
        public override Uri Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            string url = ProtectedUrl.Unprotect(reader.GetString());
            return Uri.TryCreate(url, UriKind.RelativeOrAbsolute, out Uri uri) ? uri : null;
        }

        public override void Write(Utf8JsonWriter writer, Uri value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(ProtectedUrl.Protect(value.OriginalString));
        }
    }

    internal sealed class ProtectedUrlListConverter : JsonConverter<List<string>>
    {
        public override List<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var urls = new List<string>();
            foreach (string stored in JsonSerializer.Deserialize<string[]>(ref reader, options))
            {
                string url = ProtectedUrl.Unprotect(stored);
                if (url != null)
                    urls.Add(url);
            }
            return urls;
        }

        public override void Write(Utf8JsonWriter writer, List<string> value, JsonSerializerOptions options)
        {
            writer.WriteStartArray();
            foreach (string url in value)
            {
                string stored = ProtectedUrl.Protect(url);
                if (stored != null)
                    writer.WriteStringValue(stored);
            }
            writer.WriteEndArray();
        }
    }
}
