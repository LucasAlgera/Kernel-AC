#include "pipe.h"
#include <iostream>

using namespace std;
HANDLE g_hPipe;

bool CreateServer()
{
    g_hPipe = CreateNamedPipeA(
        PIPE_NAME,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1,
        BUF_SIZE,
        BUF_SIZE,
        0,
        NULL);

    if (g_hPipe == INVALID_HANDLE_VALUE)
    {
        cout << "Cant create Pipe.\n";
        return false;
    }
    return true;
}

bool IsMouseClicked()
{
    if (!ConnectNamedPipe(g_hPipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        return false;
    }

    char buf[BUF_SIZE];
    DWORD bytesRead;
    bool clicked = false;

    if (ReadFile(g_hPipe, buf, BUF_SIZE, &bytesRead, NULL) && bytesRead == 13)
        clicked = memcmp(buf, "MOUSE_CLICKED", 13) == 0;

    DisconnectNamedPipe(g_hPipe);
    return clicked;
}

bool InjectDLL(DWORD PID, const char* dllName)
{
    HANDLE hproc = OpenProcess(PROCESS_ALL_ACCESS, false, PID);

    SIZE_T pathLen = strlen(dllName) + 1;

    void* addr = VirtualAllocEx(hproc, NULL, pathLen, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (addr != nullptr)
    {
        if (!WriteProcessMemory(hproc, addr, dllName, pathLen, NULL))
        {
            VirtualFreeEx(hproc, addr, 0, MEM_RELEASE);
            return false;
        }
        FARPROC pLoadLib = GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");

        HANDLE htread = CreateRemoteThread(hproc, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLib, addr, 0, NULL);
        if (!htread)
        {
            VirtualFreeEx(hproc, addr, 0, MEM_RELEASE);
            return false;
        }
        WaitForSingleObject(htread, INFINITE);

        CloseHandle(htread);
        VirtualFreeEx(hproc, addr, 0, MEM_RELEASE);
        CloseHandle(hproc);

        cout << "DLL loaded into game memory.\n";
        return true;
    }
    return false;
}