#pragma once
#include "ntifs.h"
#include <kbdmou.h>

typedef unsigned long DWORD;
typedef unsigned char BYTE;
typedef BYTE* PBYTE;

typedef struct _HASH_STORAGE
{
	unsigned char hash[32]; // SHA-256
	uintptr_t offset;		// the offset to the .text section
} HASH_STORAGE, * PHASH_STORAGE;

typedef enum _SAFETY_CODE
{
	None,
	DebuggerDetected,
	VirtualEnvironment,
	InjectionAttempt,
	ManuallyMappedCode,
	HashChanged, 
	SuspicousMovement
} SAFETY_CODE;

typedef struct _Report
{
	BOOLEAN SuccessfulReport;
	BOOLEAN InvalidHash;
	BOOLEAN FlaggedProcess;
	BOOLEAN ManuallyMappedCode;
	BOOLEAN HwbpDetected;
	BOOLEAN FlaggedUsbDevice;
	BOOLEAN FlaggedOpenComPort;
	BOOLEAN FlaggedNewUsbAttachment;
	BOOLEAN FlaggedHypervisorDriver;
} Report, * PReport;

#ifndef _DRIVER_SETTINGS_DEFINED
#define _DRIVER_SETTINGS_DEFINED
typedef struct _DRIVER_SETTINGS
{
	DWORD gPID;					// PiD of the game
	DWORD sPID;					// PiD of the service
	HASH_STORAGE hashes[10];
	PDEVICE_OBJECT DeviceObject;
	struct _MouseData
	{
		ULONG ButtonFlags;
		LARGE_INTEGER Time;
	} MouseData;
	Report SafetyStatus;
} DRIVER_SETTINGS, * PDRIVER_SETTINGS;
#endif
extern PDRIVER_SETTINGS g_DriverExtention;


#ifndef _FDRIVER_SETTINGS_DEFINED
#define _FDRIVER_SETTINGS_DEFINED
// Filter device extension
typedef struct _FDEVICE_EXTENSION {
	PDEVICE_OBJECT DeviceObject;           // FDO
	PDEVICE_OBJECT NextLowerDeviceObject;  // lower device in stack
	PDEVICE_OBJECT PhysicalDeviceObject;
	CONNECT_DATA   UpperConnectData;
} FDEVICE_EXTENSION, * PFDEVICE_EXTENSION;
#endif


#define WHITELIST_SIZE 5
#define MAX_PROCESS_NAME_LENGTH 256

extern CHAR g_Whitelist[WHITELIST_SIZE][MAX_PROCESS_NAME_LENGTH];

#define PROCESS_CREATE_PROCESS            0x0080
#define PROCESS_TERMINATE                 0x0001
#define PROCESS_CREATE_THREAD             0x0002
#define PROCESS_QUERY_INFORMATION         0x0400
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#define PROCESS_SET_INFORMATION           0x0200
#define PROCESS_SET_QUOTA                 0x0100
#define PROCESS_SUSPEND_RESUME            0x0800
#define PROCESS_VM_OPERATION              0x0008
#define PROCESS_VM_READ                   0x0010
#define PROCESS_VM_WRITE                  0x0020


#define TRUE 1
#define FALSE 0

// Import undocumented exported functions from ntoskrnl.exe:
EXTERN_C NTSYSAPI UCHAR* PsGetProcessImageFileName(		_In_ PEPROCESS Process);
EXTERN_C NTSYSAPI NTSTATUS PsLookupProcessByProcessId(	_In_ HANDLE ProcessId, _Out_ PEPROCESS* Process);
EXTERN_C NTSYSAPI PVOID PsGetProcessSectionBaseAddress(	__in PEPROCESS Process);
EXTERN_C NTSYSAPI NTSTATUS ZwQuerySystemInformation(	_In_ ULONG SystemInformationClass, 
														_Inout_ PVOID SystemInformation,
														_In_ ULONG SystemInformationLength,
														_Out_opt_ PULONG ReturnLength );
EXTERN_C NTSYSAPI NTSTATUS ZwQueryInformationProcess(	_In_      HANDLE           ProcessHandle,
														_In_      PROCESSINFOCLASS ProcessInformationClass,
														_Out_     PVOID            ProcessInformation,
														_In_      ULONG            ProcessInformationLength,
														_Out_opt_ PULONG           ReturnLength );

// This is for the SYSTEM_PROCESS_INFORMATION and SYSTEM_MODULE_INFORMATION structs. Other system information classes: 
// https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/api/ntexapi/system_information_class.htm
#define SystemProcessInformation 0x5
#define SystemModuleInformation  0x0B
#define ProcessImageFileName	 0x1B
typedef struct _RTL_PROCESS_MODULE_INFORMATION
{
	PVOID Section;
	PVOID MappedBase;
	PVOID ImageBase;
	ULONG ImageSize;
	ULONG Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT OffsetToFileName;
	UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES
{
	ULONG NumberOfModules;
	_Field_size_(NumberOfModules) RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;