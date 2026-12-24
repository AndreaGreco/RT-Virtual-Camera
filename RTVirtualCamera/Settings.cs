using RTVirtualCamera.Properties;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Resources;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace RTVirtualCamera
{
    public class Settings
    {
        private static string FileName
        {
            get
            {
                // %LOCALAPPDATA%\RTVirtualCamera — the install dir (Program Files)
                // is not writable for standard users.
                string dir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "RTVirtualCamera");
                Directory.CreateDirectory(dir); // idempotent
                return Path.Combine(dir, "settings.json");
            }
        }

        public static Settings Current { get; private set; } = new Settings();

        public string Language { get; set; } = string.Empty;
        public bool AutoStart { get; set; } = false;
        // Encrypted on disk (it may contain credentials), like RecentUrls: see ProtectedUrl.cs.
        [JsonConverter(typeof(ProtectedUriConverter))]
        public Uri RtspURL { get; set; }

        // Address-bar history: URLs (or local paths) that connected successfully, most
        // recent first. Fed to the source ComboBox for browse + type-ahead, like a
        // browser's URL bar. Capped at MaxRecentUrls; RtspURL stays the single "last used".
        public const int MaxRecentUrls = 15;
        [JsonConverter(typeof(ProtectedUrlListConverter))]
        public List<string> RecentUrls { get; set; } = new List<string>();

        // Moves `url` to the front of the history (dedup, case-insensitive) and trims the
        // tail to the cap. Call only after a source actually connects.
        public void AddRecentUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
                return;

            url = url.Trim();
            RecentUrls.RemoveAll(u => string.Equals(u, url, StringComparison.OrdinalIgnoreCase));
            RecentUrls.Insert(0, url);
            if (RecentUrls.Count > MaxRecentUrls)
                RecentUrls.RemoveRange(MaxRecentUrls, RecentUrls.Count - MaxRecentUrls);
        }

        // Also lock the saved URLs behind Windows Hello (HelloLock.cs). While on, the URLs live
        // only in HelloUrls on disk, and RtspURL/RecentUrls stay empty until UnlockUrlsAsync.
        // HelloChallenge is not secret. Change these through EnableHelloAsync/DisableHelloAsync.
        public bool WindowsHello { get; set; } = false;
        public string HelloChallenge { get; set; } = string.Empty;
        public string HelloUrls { get; set; } = string.Empty;

        [JsonIgnore]
        public bool UrlsLocked => WindowsHello && !HelloLock.IsUnlocked;

        public async Task<HelloStatus> EnableHelloAsync()
        {
            byte[] challenge = HelloLock.NewChallenge();
            HelloStatus status = await HelloLock.UnlockAsync(challenge, createKey: true);
            if (status != HelloStatus.Ok)
                return status;

            // Checked before dropping the DPAPI-only copy from the file.
            string urls = EncryptUrls();
            if (urls == null || HelloLock.Decrypt(urls) == null)
            {
                await HelloLock.DeleteKeyAsync();
                return HelloStatus.Failed;
            }

            HelloChallenge = Convert.ToBase64String(challenge);
            HelloUrls = urls;
            WindowsHello = true;
            Save();
            return HelloStatus.Ok;
        }

        // Prompts for Windows Hello and loads the saved URLs. KeyLost = they can't be
        // recovered any more; DisableHelloAsync starts afresh.
        public async Task<HelloStatus> UnlockUrlsAsync()
        {
            if (!UrlsLocked)
                return HelloStatus.Ok;

            byte[] challenge;
            try { challenge = Convert.FromBase64String(HelloChallenge ?? string.Empty); }
            catch (FormatException) { return HelloStatus.KeyLost; }
            if (challenge.Length == 0)
                return HelloStatus.KeyLost;

            HelloStatus status = await HelloLock.UnlockAsync(challenge, createKey: false);
            if (status != HelloStatus.Ok)
                return status;

            HelloLock.Urls urls = HelloLock.Decrypt(HelloUrls);
            if (urls == null)
            {
                HelloLock.Forget();
                return HelloStatus.KeyLost;
            }

            // URLs used while still locked stay first.
            List<string> usedWhileLocked = RecentUrls;
            RecentUrls = urls.Recent ?? new List<string>();
            for (int i = usedWhileLocked.Count - 1; i >= 0; i--)
                AddRecentUrl(usedWhileLocked[i]);
            if (RtspURL == null && Uri.TryCreate(urls.Last, UriKind.RelativeOrAbsolute, out Uri last))
                RtspURL = last;
            return HelloStatus.Ok;
        }

        // Back to DPAPI only. If the URLs are still locked, the saved ones are lost.
        public async Task DisableHelloAsync()
        {
            WindowsHello = false;
            HelloChallenge = string.Empty;
            HelloUrls = string.Empty;
            Save();
            await HelloLock.DeleteKeyAsync();
        }

        private string EncryptUrls()
        {
            return HelloLock.Encrypt(new HelloLock.Urls { Last = RtspURL?.OriginalString, Recent = RecentUrls });
        }

        // Diagnostic: burn a frame counter into every delivered frame (real + synthetic)
        // so the actual consumer-side frame rate is visible on the video itself.
        public bool FrameCounterOverlay { get; set; } = false;

        // Keep the virtual camera registered when the app closes (MF system lifetime:
        // Zoom/Teams keep it in their device list and show the offline frame until
        // the app streams again. Off = session lifetime, removed when the app closes.
        // Applied on the next virtual-camera start.
        public bool PersistentCamera { get; set; } = false;

        // Bookkeeping, not user-facing: true while a persistent camera is (believed to be)
        // left registered, so turning the option off can remove it; and the config it was
        // last started with, so a re-attach only restarts it (interrupting a consumer
        // that has it open) when the geometry actually changed.
        public bool PersistentCameraRegistered { get; set; } = false;
        public string PersistentCameraConfig { get; set; } = string.Empty;

        // Image shown by the virtual camera while there is no live video (app closed,
        // camera offline). Only the original file name is kept here for the UI; the
        // Frame Server reads its own copy (VirtualCameraWrapper.GetOfflineImagePath).
        public string OfflineImageName { get; set; } = string.Empty;

        // RTSP lower-transport preference. Auto = UDP with TCP fallback (lowest latency
        // when UDP is available). Applied to the FFmpeg engine on the next connection.
        public RtspTransportMode RtspTransport { get; set; } = RtspTransportMode.Auto;

        // Let the decoder use the GPU (d3d11va). Off forces software decode — useful when
        // a d3d11va driver misbehaves. Applied to the FFmpeg engine on the next connection.
        public bool HardwareDecode { get; set; } = true;

        // --- FFmpeg fine-tuning (applied to the engine on the next connection) ------
        // RTSP socket timeout (libav "timeout"), milliseconds. Also bounds how long a
        // dead UDP attempt waits before Auto falls back to TCP.
        public int SocketTimeoutMs { get; set; } = 5000;

        // RTP jitter/reorder buffer depth (libav "reorder_queue_size"), packets. 0 =
        // lowest latency but no tolerance for UDP reordering; a larger window absorbs the
        // packet bursts of a high-bitrate stream (prevents the "green bands" packet loss).
        public int ReorderQueueSize { get; set; } = 512;

        // Underlying UDP receive buffer for the RTSP transport (libav "buffer_size"),
        // bytes. The default socket buffer (~64 KB) overflows on a high-bitrate 1080p
        // stream and the kernel drops datagrams (green bands); a few MB absorbs the burst.
        // 0 leaves libav's default.
        public int UdpBufferSize { get; set; } = 2 * 1024 * 1024; // 2 MB

        // Demuxer max reorder delay (libav "max_delay"), milliseconds. 0 = lowest latency
        // (output as-soon-as-decoded); a small value trades latency for jitter tolerance.
        public int MaxDelayMs { get; set; } = 0;

        // Latency cap: resync-to-live threshold (ms). Lower = tighter latency, more jumps.
        public int LatencyCapMs { get; set; } = 350;

        public static void Load()
        {
            try
            {
                if (!File.Exists(FileName))
                {
                    Current = new Settings();
                    return;
                }

                ProtectedUrl.FoundPlaintext = false;
                string json = File.ReadAllText(FileName);
                Settings loaded = JsonSerializer.Deserialize<Settings>(json);
                Current = loaded ?? new Settings();
            }
            catch
            {
                Current = new Settings();
                return;
            }

            // Written by an older version with the URLs in clear: encrypt them now.
            if (ProtectedUrl.FoundPlaintext)
            {
                try { Current.Save(); }
                catch { /* not writable right now: retried on the next load or save */ }
            }
        }

        public void Save()
        {
            var options = new JsonSerializerOptions();
            options.WriteIndented = true;

            Settings file = this;
            if (WindowsHello)
            {
                // Still locked: keep the saved URLs exactly as they are.
                if (HelloLock.IsUnlocked)
                    HelloUrls = EncryptUrls() ?? HelloUrls;

                file = (Settings)MemberwiseClone();
                file.RtspURL = null;
                file.RecentUrls = new List<string>();
            }
            File.WriteAllText(FileName, JsonSerializer.Serialize(file, options));
        }

        public string GetEffectiveLanguage()
        {
            if (!string.IsNullOrWhiteSpace(Language))
            {
                return Language;
            }

            try
            {
                return CultureInfo.InstalledUICulture.Name;
            }
            catch
            {
                return "en";
            }
        }
    }

    internal static class AppStrings
    {
        private static readonly ResourceManager ResourceManager = Resources.ResourceManager;

        public static string Get(string key)
        {
            string value = ResourceManager.GetString(key, LocalizationManager.ResolveCulture());
            return string.IsNullOrEmpty(value) ? key : value;
        }
    }
}
