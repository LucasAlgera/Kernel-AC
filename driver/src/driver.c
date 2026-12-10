#include "driver.h"
#include "io.h"
#include "callbacks.h"
#include <stdlib.h>
#include <wdmsec.h>
#include "common.h"
#include "moufltr.h"
#include "hid.h"
#include "driver_monitor.h"
#include "ntos_integrity.h"

// #define ENABLE_KD_PROTECTION
#define BOOT_LOAD

DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"); 
DEFINE_GUID(GUID_ANTI_CHEAT, 0x0dc6f182, 0x623f, 0x41fc, 0xb6, 0xdd, 0x1e, 0x49, 0xf4, 0x71, 0x7b, 0x00); // {0dc6f182-623f-41fc-b6dd-1e49f4717b00} - custom guid

UNICODE_STRING g_DeviceName = RTL_CONSTANT_STRING(L"\\Device\\KernelAC");
UNICODE_STRING g_DeviceSymbolicLink = RTL_CONSTANT_STRING(L"\\??\\KernelAC");

PDRIVER_SETTINGS g_DriverExtention = NULL;

NTSTATUS DriverAddDevice(IN DRIVER_OBJECT* pDriverObject, IN DEVICE_OBJECT* pPhysicalDeviceObject)
/*
This function routine gets called as a response to the AddDevice routine from the PnP manager. 
Our new new device should match the PDO.

NOTE: After this is ran, either a full reboot is needed or I find a way to restart specific PnP devices..
*/
{

    NTSTATUS status;
    PDEVICE_OBJECT functionalDeviceObject = NULL;

    DbgPrint("[AC] MyDriver: AddDevice PDO=%p\n", pPhysicalDeviceObject);

    // Our Filter driver is nameless so does not need to be secured
    status = IoCreateDevice(
        pDriverObject,
        sizeof(FDEVICE_EXTENSION),
        NULL,
        pPhysicalDeviceObject->DeviceType, // match the real device type
        0,
        FALSE,
        &functionalDeviceObject
    );

    if (!NT_SUCCESS(status)) 
    {
        DbgPrint("[AC] Failed to create filter device! \n");
        return status;
    }

    // device extention mostly used for forwarding IRP's to the next device in the stack
    PFDEVICE_EXTENSION devExt = (PFDEVICE_EXTENSION)functionalDeviceObject->DeviceExtension;
    RtlZeroMemory(devExt, sizeof(FDEVICE_EXTENSION));

    devExt->DeviceObject = functionalDeviceObject;
    devExt->PhysicalDeviceObject = pPhysicalDeviceObject;

    devExt->NextLowerDeviceObject = IoAttachDeviceToDeviceStack(
        functionalDeviceObject,
        pPhysicalDeviceObject
    );

    if (devExt->NextLowerDeviceObject == NULL) 
    {
        DbgPrint("[AC] IoAttachDeviceToDeviceStack failed.. \n");
        IoDeleteDevice(functionalDeviceObject);
        return STATUS_DEVICE_REMOVED;
    }

    // Copy flags from PDO 
    functionalDeviceObject->Characteristics = pPhysicalDeviceObject->Characteristics;
    functionalDeviceObject->AlignmentRequirement = pPhysicalDeviceObject->AlignmentRequirement;
    functionalDeviceObject->Flags |= (devExt->NextLowerDeviceObject->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
    functionalDeviceObject->StackSize = devExt->NextLowerDeviceObject->StackSize; // (+1)?
    
    functionalDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING; // Ready to recieve IRP's

    DbgPrint("[AC] DriverAddDevice succeeded: FDO=%p, NextLower=%p\n", functionalDeviceObject, devExt->NextLowerDeviceObject);

    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(IN PDRIVER_OBJECT pDriverObject, IN PUNICODE_STRING RegistryPath)
/*
This function is called as the entry point of the driver, important things happening: 
- Creation of the deviceless driver (software driver) which accepts user-mode IRP's from the AC service. 
- Setup of MajorFunctions which support dual-mode drivers (filter driver + deviceless driver).
- Creates symbolic links for the AC service and registers basic callbacks. 
*/
{
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    UNREFERENCED_PARAMETER(RegistryPath);

#ifdef ENABLE_KD_PROTECTION
    if (IsKdPresent())
    {
        if (!NT_SUCCESS(KdDisableDebugger()))
        {
            DbgPrint("Couldn't disable debugger! \n");
            return status;
        }
        DbgPrint("Disabled debugger! \n");
    }
#endif // ENABLE_KD_PROTECTION

    // Make sure the filter driver passes along most incoming IRP's along 
    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
    {
        pDriverObject->MajorFunction[i] = PassIRP;
    }

    // Set all the specific functionalities
    pDriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    pDriverObject->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = InternalDispatchDeviceControl;
    pDriverObject->MajorFunction[IRP_MJ_CREATE] = CreateCloseHandler;
    pDriverObject->MajorFunction[IRP_MJ_CLOSE] = CreateCloseHandler;
    pDriverObject->MajorFunction[IRP_MJ_CLEANUP] = CreateCloseHandler;
    pDriverObject->DriverExtension->AddDevice = DriverAddDevice;
    pDriverObject->DriverUnload = DriverUnload;

    // TODO: Make sure some mutex guarding takes place
    DbgPrint("[AC] Entering DriverEntry \n");


    status = IoCreateDeviceSecure(
        pDriverObject, 
        sizeof(DRIVER_SETTINGS),
        &g_DeviceName, 
        FILE_DEVICE_UNKNOWN, 
        FILE_DEVICE_SECURE_OPEN, 
        FALSE, 
        &sddl,
        &GUID_ANTI_CHEAT,
        &pDriverObject->DeviceObject);


    if (pDriverObject->DeviceObject != NULL)
    {
        g_DriverExtention = pDriverObject->DeviceObject->DeviceExtension;
        g_DriverExtention->DeviceObject = pDriverObject->DeviceObject;
    }


    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] IoCreateDevice failed, status %x \n", status);
        return status;
    }
    DbgPrint("[AC] IoCreateDevice succeeded \n");

    status = IoCreateSymbolicLink(&g_DeviceSymbolicLink, &g_DeviceName);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] IoCreateSymbolicLink failed, status %x \n", status);

        IoDeleteDevice(pDriverObject->DeviceObject);
        return status;
    }
    DbgPrint("[AC] IoCreateSymbolicLink succeeded");


    status = RegisterCallbacks();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] RegisterCallbacks failed, status %x \n", status);

        IoDeleteDevice(pDriverObject->DeviceObject);
        IoDeleteSymbolicLink(&g_DeviceSymbolicLink);
        return status;
    }

    status = RegisterHUBCallbacks(pDriverObject);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] RegisterCallbacks failed, status %x \n", status);

        IoDeleteDevice(pDriverObject->DeviceObject);
        UnRegisterCallbacks();
        IoDeleteSymbolicLink(&g_DeviceSymbolicLink);
        return status;
    }

    status = RegisterImageMonitoring(FALSE);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] Register Image monitoring failed, status %x \n", status);

        UnRegisterHUBCallbacks();
        IoDeleteDevice(pDriverObject->DeviceObject);
        UnRegisterCallbacks();
        IoDeleteSymbolicLink(&g_DeviceSymbolicLink);
        return status;
    }

    PerformOSIntegrityChecks();

    if (NT_SUCCESS(EnforceIOMMU()))
        DbgPrint("[AC] IOMMU is enabled! \n");

    DbgPrint("[AC] Driver Entry Succeeded. \n");
    return STATUS_SUCCESS;
}

NTSTATUS DriverUnload(IN PDRIVER_OBJECT pDriverObject)
/*
This function is kind of obsolete since the driver wont unload when it's used in PnP...
*/
{
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    UnRegisterCallbacks();

    status = IoDeleteSymbolicLink(&g_DeviceSymbolicLink);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AC] Failed to delete SymbolicLink, status %x", status);
    }

    if (pDriverObject->DeviceObject)
    {
        IoDeleteDevice(pDriverObject->DeviceObject);
        DbgPrint("[AC] Deleted Device \n");
    }
    DbgPrint("Stopped Driver \n");

    return STATUS_SUCCESS;
}

BOOLEAN IsKdPresent()
{
    if (*KdDebuggerEnabled && !*KdDebuggerNotPresent) 
        return TRUE;

    // If KdDebuggerNotPresent is tampered with, this function refreshes by communicating with the host machine
    if (!KdRefreshDebuggerNotPresent()) 
        return TRUE;

    return FALSE;
}

