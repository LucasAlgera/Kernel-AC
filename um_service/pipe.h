#pragma once
#include <Windows.h>
#define PIPE_NAME "\\\\.\\pipe\\AC"
#define BUF_SIZE  32

bool CreateServer();

bool IsMouseClicked();

bool InjectDLL(DWORD PID, const char* dllName);