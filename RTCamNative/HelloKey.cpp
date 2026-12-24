// Windows Hello signature, P/Invoked by the C# app (RTVirtualCamera/HelloLock.cs), which
// derives from it the key that encrypts the saved camera addresses. The private key is
// created and held by Windows Hello (TPM when available) and every use asks for the
// PIN / fingerprint / face.
//
// Compiled native (no /clr, no PCH) as C++20: C++/WinRT needs coroutine support.
// Call from a worker (MTA) thread: these functions block while the prompt is open.
#include <windows.h>
#include <chrono>
#include <cstring>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>

#pragma comment(lib, "windowsapp.lib")
#pragma comment(lib, "user32.lib")

using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Security::Credentials;
using namespace winrt::Windows::Security::Cryptography;

namespace
{
	constexpr wchar_t kKeyName[] = L"RTVirtualCamera.Addresses";

	// Must match HelloStatus in HelloLock.cs.
	enum HelloStatus : int
	{
		HelloOk = 0,
		HelloCanceled = 1,
		HelloUnavailable = 2, // not supported, or no PIN set up for this user
		HelloKeyLost = 3,     // the key no longer exists (e.g. Windows Hello was reset)
		HelloFailed = 4,
	};

	int ToStatus(KeyCredentialStatus status)
	{
		switch (status)
		{
		case KeyCredentialStatus::Success: return HelloOk;
		case KeyCredentialStatus::UserCanceled:
		case KeyCredentialStatus::UserPrefersPassword: return HelloCanceled;
		case KeyCredentialStatus::NotFound: return HelloKeyLost;
		default: return HelloFailed;
		}
	}

	// Waits for a prompt to be answered. For a desktop app Windows may open it behind
	// the other windows, so bring it to the front once it shows up.
	template <typename TOperation>
	auto WaitForPrompt(TOperation const& operation)
	{
		for (int i = 0; i < 50; ++i) // up to ~5 s
		{
			if (operation.wait_for(std::chrono::milliseconds(100)) != AsyncStatus::Started)
				break;
			if (HWND prompt = FindWindowW(L"Credential Dialog Xaml Host", nullptr))
			{
				SetForegroundWindow(prompt);
				break;
			}
		}
		return operation.get();
	}
}

extern "C" {

	// Signs `challenge` with the app's Windows Hello key. RSA PKCS#1 v1.5 is deterministic:
	// same key + same challenge = same signature. createKey != 0 makes a new key first,
	// replacing any previous one. Returns a HelloStatus.
	__declspec(dllexport) int VCam_HelloSign(const BYTE* challenge, UINT32 challengeLen, int createKey,
		BYTE* signature, UINT32 capacity, UINT32* signatureLen)
	{
		if (!challenge || challengeLen == 0 || !signature || !signatureLen)
			return HelloFailed;
		*signatureLen = 0;

		try
		{
			if (!KeyCredentialManager::IsSupportedAsync().get())
				return HelloUnavailable;

			KeyCredentialRetrievalResult key = createKey
				? WaitForPrompt(KeyCredentialManager::RequestCreateAsync(
					kKeyName, KeyCredentialCreationOption::ReplaceExisting))
				: KeyCredentialManager::OpenAsync(kKeyName).get();
			if (key.Status() != KeyCredentialStatus::Success)
				return ToStatus(key.Status());

			auto data = CryptographicBuffer::CreateFromByteArray(
				winrt::array_view<const uint8_t>(challenge, challenge + challengeLen));
			KeyCredentialOperationResult result = WaitForPrompt(key.Credential().RequestSignAsync(data));
			if (result.Status() != KeyCredentialStatus::Success)
				return ToStatus(result.Status());

			auto bytes = result.Result();
			if (bytes.Length() == 0 || bytes.Length() > capacity)
				return HelloFailed;
			std::memcpy(signature, bytes.data(), bytes.Length());
			*signatureLen = bytes.Length();
			return HelloOk;
		}
		catch (...)
		{
			return HelloFailed;
		}
	}

	// Deletes the app's Windows Hello key (option turned off). Best effort.
	__declspec(dllexport) void VCam_HelloDeleteKey()
	{
		try
		{
			KeyCredentialManager::DeleteAsync(kKeyName).get();
		}
		catch (...)
		{
			// Nothing to delete, or Windows Hello no longer available.
		}
	}
}
