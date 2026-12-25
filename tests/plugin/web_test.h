// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

static void pump (window &w, std::function<bool ()> done)
{
	auto until = GetTickCount64 () + 15000;
	while (!done ())
	{
		MSG msg;
		while (PeekMessageW (&msg, nullptr, 0, 0, PM_REMOVE))
		{
			TranslateMessage (&msg);
			DispatchMessageW (&msg);
		}
		if (!w.error.empty ())
			printf ("STA error %ls\n", w.error.c_str ());
		CHECK (w.error.empty () && GetTickCount64 () < until);
		if (!w.disposed)
			w.tick ();
		Sleep (5);
	}
}

static std::wstring script (window &w, LPCWSTR text)
{
	bool done = false;
	std::wstring result;
	check (w.browser->ExecuteScript (text, Callback<ICoreWebView2ExecuteScriptCompletedHandler> (
		[&] (HRESULT hr, LPCWSTR json) -> HRESULT
		{
			CHECK (SUCCEEDED (hr));
			result = json;
			done = true;
			return S_OK;
		}).Get ()));
	pump (w, [&] { return done; });
	return result;
}
