// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace UnitFlow {
  public static class WindowsLauncher {
    [StructLayout(LayoutKind.Sequential)]
    struct SidAttributes { public IntPtr sid; public uint attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct TokenMandatoryLabel { public SidAttributes label; }
    [StructLayout(LayoutKind.Sequential)]
    struct Capabilities { public IntPtr sid, capabilities; public uint count, reserved; }
    [StructLayout(LayoutKind.Sequential)]
    struct Startup {
      public int size;
      public IntPtr reserved, desktop, title;
      public int x, y, width, height, cols, rows, fill, flags;
      public short show, reservedSize;
      public IntPtr reservedData, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedStartup { public Startup startup; public IntPtr attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { public IntPtr process, thread; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
      public long processTime, jobTime; public uint flags;
      public UIntPtr minWorkingSet, maxWorkingSet; public uint active;
      public UIntPtr affinity; public uint priority, scheduling;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Limits {
      public BasicLimits basic;
      public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes;
      public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory;
    }
    [DllImport("kernel32", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int type, ref Limits limits, int size);
    [DllImport("kernel32", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr bytes);
    [DllImport("kernel32", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32")] static extern IntPtr GetStdHandle(int index);
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32", SetLastError=true)] static extern bool DuplicateHandle(IntPtr src, IntPtr h, IntPtr dst, out IntPtr dup, uint access, bool inherit, uint options);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessAsUserW(IntPtr token, string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr input, uint flags, int disableCount, IntPtr disable, int deleteCount, IntPtr delete, int restrictCount, [In] SidAttributes[] restrict, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool SetTokenInformation(IntPtr token, int kind, ref TokenMandatoryLabel label, int bytes);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr caps, uint count, out IntPtr sid);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("kernelbase", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool DeriveCapabilitySidsFromName(string name, out IntPtr groups, out uint groupCount,
                                                    out IntPtr caps, out uint capCount);
    [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr ptr);
    [DllImport("advapi32")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint timeout);
    [DllImport("kernel32", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    const int SE_FILE_OBJECT = 1;
    const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    const uint DACL_SECURITY_INFORMATION = 0x00000004;
    const uint LABEL_SECURITY_INFORMATION = 0x10;
    const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    const uint UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;
    const ushort SE_DACL_PROTECTED = 0x1000;
    const uint SDDL_REVISION_1 = 1;
    const uint ACL_REVISION = 2;
    const uint NO_INHERITANCE = 0x0;
    const uint OBJECT_INHERIT_ACE = 0x1;
    const uint CONTAINER_INHERIT_ACE = 0x2;
    const uint SYSTEM_MANDATORY_LABEL_NO_WRITE_UP = 0x1;
    const int GRANT_ACCESS = 1;
    const int DENY_ACCESS = 3;
    const int REVOKE_ACCESS = 4;
    const int TRUSTEE_IS_SID = 0;
    const int TRUSTEE_IS_UNKNOWN = 0;
    const int AclSizeInformation = 2;
    const byte ACCESS_ALLOWED_ACE_TYPE = 0;
    const byte ACCESS_DENIED_ACE_TYPE = 1;
    const byte OBJECT_INHERIT_ACE_FLAG = 0x01;
    const byte CONTAINER_INHERIT_ACE_FLAG = 0x02;
    const byte INHERIT_ONLY_ACE = 0x08;
    const byte INHERITED_ACE = 0x10;
    const uint GENERIC_READ = 0x80000000u;
    const uint DELETE_ACCESS = 0x00010000u;
    const uint READ_CONTROL = 0x00020000u;
    const uint WRITE_DAC = 0x00040000u;
    const uint WRITE_OWNER = 0x00080000u;
    const uint FILE_READ_ATTRIBUTES = 0x00000080u;
    const int MAX_SHARED_STATE_BYTES = 1024 * 1024;
    const uint FILE_SHARE_READ = 0x00000001u;
    const uint FILE_SHARE_WRITE = 0x00000002u;
    const uint FILE_SHARE_DELETE = 0x00000004u;
    const uint OPEN_EXISTING = 3u;
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;
    const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
    const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010u;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400u;
    const int FileBasicInfo = 0;
    const int FileDispositionInfo = 4;
    const int FileIdInfo = 18;
    const int FileIdType = 0;
    const int ExtendedFileIdType = 2;
    const int SID_NAME_USE_USER = 1;
    const int ERROR_INSUFFICIENT_BUFFER = 122;
    const int ERROR_NONE_MAPPED = 1332;
    const uint FILE_NAME_NORMALIZED = 0x0u;
    const uint VOLUME_NAME_DOS = 0x0u;
    static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    const uint MOVEFILE_REPLACE_EXISTING = 0x00000001u;
    const uint MOVEFILE_WRITE_THROUGH = 0x00000008u;
    const int MaxPayloadPathListCount = 4096;
    // [Pi R14 #5] Strictly >= MaxPayloadPathListCount (4096) + expanded grants dirs
    // (sharedDirectory, userDirectory) so Provision can NEVER emit a denied count
    // that Undo rejects as invalid.
    const int MaxJournalPathListCount = 4112;
    const int MaxJournalNullDaclCount = 8224;
    const int CurrentIdentityVersion = 2;
    const FileSystemRights AUTHORIZED_USER_STATE_FILE_RIGHTS =
      FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Delete |
      FileSystemRights.ReadPermissions | FileSystemRights.Synchronize;
    static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier("S-1-3-4");
    const uint AUTHORIZED_USER_STATE_FILE_MASK = unchecked((uint)AUTHORIZED_USER_STATE_FILE_RIGHTS);
    const uint SHARED_DIR_AUTH_REQUIRED_MASK =
      unchecked((uint)(FileSystemRights.ListDirectory | FileSystemRights.CreateFiles | FileSystemRights.Traverse));
    const uint STATE_WRITE_MODIFY_MASK = 0x000D0116u;
    const uint WORKSPACE_AUTHORIZED_READ_MASK = 0x00120089u;
    const uint SHARED_DIR_FORBIDDEN_MASK = 0x030D0150u;
    // Write/create/append/delete/delete-child/write-ea/write-attr/modify/write-dac/write-owner/max-allowed:
    const uint SHARED_DIR_UNTRUSTED_WRITE_MASK = 0x030D0156u;

    enum ByIdOpenStatus {
      Found,
      ConfirmedDeletedOnMatchingVolume,
      VolumeUnavailable,
      BlockedReparse,
      UnexpectedTarget,
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ByHandleFileInformation {
      public uint FileAttributes;
      public uint CreationTimeLow, CreationTimeHigh;
      public uint LastAccessTimeLow, LastAccessTimeHigh;
      public uint LastWriteTimeLow, LastWriteTimeHigh;
      public uint VolumeSerialNumber;
      public uint FileSizeHigh, FileSizeLow;
      public uint NumberOfLinks;
      public uint FileIndexHigh, FileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileBasicInfoStruct {
      public long CreationTime;
      public long LastAccessTime;
      public long LastWriteTime;
      public long ChangeTime;
      public uint FileAttributes;
      public uint Reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileDispositionInfoStruct {
      [MarshalAs(UnmanagedType.U1)]
      public bool DeleteFile;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_128 {
      public byte B0, B1, B2, B3, B4, B5, B6, B7;
      public byte B8, B9, B10, B11, B12, B13, B14, B15;
      public byte[] ToBytes() {
        return new byte[] {
          B0, B1, B2, B3, B4, B5, B6, B7,
          B8, B9, B10, B11, B12, B13, B14, B15,
        };
      }
      public static FILE_ID_128 FromBytes(byte[] bytes) {
        if (bytes == null || bytes.Length != 16)
          throw new ArgumentException("Expected 16-byte FILE_ID_128", "bytes");
        return new FILE_ID_128 {
          B0 = bytes[0], B1 = bytes[1], B2 = bytes[2], B3 = bytes[3],
          B4 = bytes[4], B5 = bytes[5], B6 = bytes[6], B7 = bytes[7],
          B8 = bytes[8], B9 = bytes[9], B10 = bytes[10], B11 = bytes[11],
          B12 = bytes[12], B13 = bytes[13], B14 = bytes[14], B15 = bytes[15],
        };
      }
      public bool IsZero() {
        return (B0 | B1 | B2 | B3 | B4 | B5 | B6 | B7 |
                B8 | B9 | B10 | B11 | B12 | B13 | B14 | B15) == 0;
      }
      public bool Equals128(FILE_ID_128 other) {
        return B0 == other.B0 && B1 == other.B1 && B2 == other.B2 && B3 == other.B3 &&
               B4 == other.B4 && B5 == other.B5 && B6 == other.B6 && B7 == other.B7 &&
               B8 == other.B8 && B9 == other.B9 && B10 == other.B10 && B11 == other.B11 &&
               B12 == other.B12 && B13 == other.B13 && B14 == other.B14 && B15 == other.B15;
      }
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_INFO {
      public ulong VolumeSerialNumber;
      public FILE_ID_128 FileId;
    }
    [StructLayout(LayoutKind.Explicit, Size=24)]
    struct FILE_ID_DESCRIPTOR {
      [FieldOffset(0)] public uint dwSize;
      [FieldOffset(4)] public int Type;
      [FieldOffset(8)] public long FileId;
      [FieldOffset(16)] public long Reserved;
      [FieldOffset(8)] public FILE_ID_128 ExtendedFileId;
    }
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
      IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumePathNameW(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr FindFirstVolumeW(StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool FindNextVolumeW(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool FindVolumeClose(IntPtr hFindVolume);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationW(string lpRootPathName, StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,
      out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength, out uint lpFileSystemFlags,
      StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationByHandleW(SafeFileHandle hFile, StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,
      out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength, out uint lpFileSystemFlags,
      StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
    [DllImport("kernel32", SetLastError=true)]
    static extern SafeFileHandle OpenFileById(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,
      uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation info);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass,
      out FileBasicInfoStruct fileInformation, uint dwBufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass,
      out FILE_ID_INFO fileInformation, uint dwBufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle hFile, int fileInformationClass,
      ref FileDispositionInfoStruct fileInformation, uint dwBufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool ReadFile(SafeFileHandle hFile, byte[] lpBuffer, uint nNumberOfBytesToRead,
      out uint lpNumberOfBytesRead, IntPtr lpOverlapped);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

    [StructLayout(LayoutKind.Sequential)]
    struct TrusteeW {
      public IntPtr pMultipleTrustee;
      public int MultipleTrusteeOperation;
      public int TrusteeForm;
      public int TrusteeType;
      public IntPtr ptstrName;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExplicitAccessW {
      public uint grfAccessPermissions;
      public int grfAccessMode;
      public uint grfInheritance;
      public TrusteeW Trustee;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AclSizeInfo {
      public uint AceCount;
      public uint AclBytesInUse;
      public uint AclBytesFree;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AceHeader {
      public byte AceType;
      public byte AceFlags;
      public ushort AceSize;
    }

    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint GetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32")]
    static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32")]
    static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetEntriesInAclW(uint countOfExplicitEntries, ref ExplicitAccessW listOfExplicitEntries,
      IntPtr oldAcl, out IntPtr newAcl);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAclInformation(IntPtr acl, out AclSizeInfo aclInformation, uint aclInformationLength, int aclInformationClass);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAce(IntPtr acl, uint aceIndex, out IntPtr ace);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool DeleteAce(IntPtr acl, uint aceIndex);
    [DllImport("advapi32")]
    static extern bool EqualSid(IntPtr sid1, IntPtr sid2);
    [DllImport("advapi32")]
    static extern bool IsValidSid(IntPtr sid);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool LookupAccountSidW(string lpSystemName, IntPtr lpSid, StringBuilder lpName, ref uint cchName,
      StringBuilder lpReferencedDomainName, ref uint cchReferencedDomainName, out int peUse);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorControl(IntPtr securityDescriptor, out ushort control, out uint revision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool InitializeAcl(IntPtr acl, uint aclLength, uint aclRevision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddAce(IntPtr acl, uint aceRevision, uint startingAceIndex, IntPtr aceList, uint aceListLength);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddMandatoryAce(IntPtr acl, uint aceRevision, uint aceFlags, uint mandatoryPolicy, IntPtr labelSid);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr securityDescriptor, uint stringSDRevision,
      uint securityInformation, out IntPtr stringSecurityDescriptor, out uint stringSecurityDescriptorLen);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSDRevision,
      out IntPtr securityDescriptor, out uint securityDescriptorSize);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorDacl(IntPtr securityDescriptor, out bool daclPresent, out IntPtr dacl, out bool daclDefaulted);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorSacl(IntPtr securityDescriptor, out bool saclPresent, out IntPtr sacl, out bool saclDefaulted);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    sealed class Resources : IDisposable {
      readonly Stack<Action> cleanup = new Stack<Action>();
      public void Own(Action action) { cleanup.Push(action); }
      public IntPtr Buffer(int n) { IntPtr p = Marshal.AllocHGlobal(n); Own(delegate { Marshal.FreeHGlobal(p); }); return p; }
      public IntPtr Sid(SecurityIdentifier s) {
        byte[] raw = new byte[s.BinaryLength]; s.GetBinaryForm(raw, 0);
        IntPtr p = Buffer(raw.Length); Marshal.Copy(raw, 0, p, raw.Length); return p;
      }
      public void Dispose() {
        Exception failure = null;
        while (cleanup.Count > 0) try { cleanup.Pop()(); } catch (Exception e) { failure = e; }
        if (failure != null) throw failure;
      }
    }

    static uint GetAclAceCount(IntPtr acl) {
      if (acl == IntPtr.Zero) return 0;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return info.AceCount;
    }

    static bool IsTargetInvocationAce(IntPtr acePtr, AceHeader header, IntPtr targetSid, byte targetAceType) {
      if ((header.AceFlags & INHERITED_ACE) != 0) return false;
      if (header.AceType != targetAceType || header.AceSize < 16) return false;
      IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
      return IsValidSid(aceSid) && EqualSid(aceSid, targetSid);
    }

    static bool HasExplicitSidAce(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      uint aceCount = GetAclAceCount(acl);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) return true;
      }
      return false;
    }

    static bool HasLeadingFullDeny(IntPtr acl, IntPtr sid, bool dir) {
      if (acl == IntPtr.Zero) return false;
      AclSizeInfo info;
      Check(GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation));
      uint full = (uint)FileSystemRights.FullControl;
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr p;
        Check(GetAce(acl, i, out p));
        AceHeader h = (AceHeader)Marshal.PtrToStructure(p, typeof(AceHeader));
        if (h.AceType != ACCESS_DENIED_ACE_TYPE || (h.AceFlags & INHERITED_ACE) != 0 || h.AceSize < 16) {
          return false;
        }
        if (h.AceFlags != (dir ? 3 : 0)) continue;
        uint mask = unchecked((uint)Marshal.ReadInt32(p, 4));
        if ((mask & full) != full) continue;
        IntPtr s = IntPtr.Add(p, 8);
        if (16 + 4 * Marshal.ReadByte(s, 1) == h.AceSize && IsValidSid(s) && EqualSid(s, sid)) {
          return true;
        }
      }
      return false;
    }

    static List<byte[]> SnapshotUnrelatedAces(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      var snapshot = new List<byte[]>();
      uint aceCount = GetAclAceCount(acl);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) continue;
        if (header.AceSize < 4) continue;
        byte[] rawAce = new byte[header.AceSize];
        Marshal.Copy(acePtr, rawAce, 0, header.AceSize);
        snapshot.Add(rawAce);
      }
      return snapshot;
    }

    static bool AceBytesEqual(byte[] a, byte[] b) {
      if (a.Length != b.Length) return false;
      for (int i = 0; i < a.Length; ++i) {
        if (a[i] != b[i]) return false;
      }
      return true;
    }

    static bool AllUnrelatedAcesPreserved(List<byte[]> beforeAces, List<byte[]> afterAces) {
      if (beforeAces.Count == 0) return true;
      bool[] matched = new bool[afterAces.Count];
      for (int i = 0; i < beforeAces.Count; ++i) {
        bool found = false;
        for (int j = 0; j < afterAces.Count; ++j) {
          if (!matched[j] && AceBytesEqual(beforeAces[i], afterAces[j])) {
            matched[j] = true;
            found = true;
            break;
          }
        }
        if (!found) return false;
      }
      return true;
    }

    static List<byte[]> SnapshotAllAces(IntPtr acl) {
      var snapshot = new List<byte[]>();
      uint aceCount = GetAclAceCount(acl);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to read ACE during DACL snapshot: " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (header.AceSize < 4) continue;
        byte[] rawAce = new byte[header.AceSize];
        Marshal.Copy(acePtr, rawAce, 0, header.AceSize);
        snapshot.Add(rawAce);
      }
      return snapshot;
    }

    static bool AceListsEqualExact(List<byte[]> a, List<byte[]> b) {
      if (a.Count != b.Count) return false;
      for (int i = 0; i < a.Count; ++i) {
        if (!AceBytesEqual(a[i], b[i])) return false;
      }
      return true;
    }

    static bool IsNullDacl(string path) {
      if (!Directory.Exists(path) && !File.Exists(path)) return false;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox grant");
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to inspect DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        return dacl == IntPtr.Zero;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool IsNullDaclOnHandle(SafeFileHandle handle, string pathHint) {
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting DACL on pinned handle for " + pathHint);
      if (err != 0)
        throw new IOException("Failed to inspect DACL on pinned handle for " + pathHint + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        return dacl == IntPtr.Zero;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static uint ExpandGenericFileRights(uint mask) {
      uint expanded = mask & 0x0FFFFFFFu;
      if ((mask & 0x10000000u) != 0) expanded |= 0x001F01FFu; // GENERIC_ALL -> FILE_ALL_ACCESS
      if ((mask & 0x80000000u) != 0) expanded |= 0x00120089u; // GENERIC_READ -> FILE_GENERIC_READ
      if ((mask & 0x40000000u) != 0) expanded |= 0x00120116u; // GENERIC_WRITE -> FILE_GENERIC_WRITE
      if ((mask & 0x20000000u) != 0) expanded |= 0x001200A0u; // GENERIC_EXECUTE -> FILE_GENERIC_EXECUTE
      return expanded;
    }

    static bool SidMatchesAny(IntPtr candidateSid, List<IntPtr> targets) {
      for (int i = 0; i < targets.Count; ++i) {
        if (EqualSid(candidateSid, targets[i])) return true;
      }
      return false;
    }

    static bool DaclGrantsSidSet(IntPtr dacl, bool isDir, uint requiredMask, List<IntPtr> allowSids, List<IntPtr> denySids) {
      if (dacl == IntPtr.Zero) return true;
      uint aceCount = GetAclAceCount(dacl);
      uint remaining = requiredMask;
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(dacl, i, out acePtr)) return false;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        if (header.AceType != ACCESS_ALLOWED_ACE_TYPE && header.AceType != ACCESS_DENIED_ACE_TYPE) return false;
        if (header.AceSize < 16) return false;
        uint aceMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (!IsValidSid(aceSid)) return false;
        if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
          if (SidMatchesAny(aceSid, denySids) && (aceMask & remaining) != 0) return false;
        } else if (SidMatchesAny(aceSid, allowSids)) {
          bool inheritable = !isDir ||
            ((header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) == (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG));
          if (inheritable) {
            remaining &= ~aceMask;
            if (remaining == 0) return true;
          }
        }
      }
      return remaining == 0;
    }

    // For restricted-token-acl-job, check whether the target workspace's existing
    // DACL already grants BOTH the current user/logon primary token AND the
    // restricted SID list ([invocationSid, RESTRICTED_CODE]) the required access
    // (including a NULL DACL). When already granted, skip mutating the workspace
    // DACL completely to eliminate the read-modify-write window entirely.
    static bool DaclAlreadyGrantsRestrictedAccess(string path, FileSystemRights requiredRights, SecurityIdentifier invocationSid) {
      requiredRights |= FileSystemRights.Synchronize;
      if (!Directory.Exists(path) && !File.Exists(path)) return false;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox grant");
      bool isDir = Directory.Exists(path);
      IntPtr owner, group, oldDacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out oldDacl, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to read DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (oldDacl == IntPtr.Zero) return true;
        uint requiredMask = ExpandGenericFileRights(unchecked((uint)requiredRights));
        using (var r = new Resources()) {
          var identity = WindowsIdentity.GetCurrent();
          var primaryAllow = new List<IntPtr>();
          var primaryDeny = new List<IntPtr>();
          IntPtr userPtr = r.Sid(identity.User);
          primaryAllow.Add(userPtr);
          primaryDeny.Add(userPtr);
          IntPtr worldPtr = r.Sid(new SecurityIdentifier(WellKnownSidType.WorldSid, null));
          IntPtr authPtr = r.Sid(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null));
          primaryAllow.Add(worldPtr);
          primaryAllow.Add(authPtr);
          primaryDeny.Add(worldPtr);
          primaryDeny.Add(authPtr);
          if (identity.Groups != null) {
            foreach (IdentityReference grp in identity.Groups) {
              var grpSid = grp as SecurityIdentifier;
              if (grpSid != null) primaryDeny.Add(r.Sid(grpSid));
            }
          }
          var restrictedSids = new List<IntPtr>();
          restrictedSids.Add(r.Sid(invocationSid));
          restrictedSids.Add(r.Sid(new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null)));
          return DaclGrantsSidSet(oldDacl, isDir, requiredMask, primaryAllow, primaryDeny) &&
                 DaclGrantsSidSet(oldDacl, isDir, requiredMask, restrictedSids, restrictedSids);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void DeleteExplicitSidAces(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      if (acl == IntPtr.Zero) return;
      uint aceCount = GetAclAceCount(acl);
      for (int i = (int)aceCount - 1; i >= 0; --i) {
        IntPtr acePtr;
        if (!GetAce(acl, (uint)i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) {
          if (!DeleteAce(acl, (uint)i)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to delete invocation-specific sandbox ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
        }
      }
    }

    // Tier 1 (mxc-processcontainer) performs zero workspace DACL writes.
    // For Tier 2 (appcontainer-lpac-job) and Tier 3 (restricted-token-acl-job),
    // EVERY privateRoot (inside AND outside workspace) receives explicit
    // inheritable DENY ACEs and descendant verification because an external
    // directory or descendant can grant access to ALL RESTRICTED APPLICATION
    // PACKAGES (S-1-15-2-2), ALL APPLICATION PACKAGES (S-1-15-2-1), or a NULL
    // DACL. For Tier 3 (restricted-token-acl-job), workspace DACL mutation is
    // skipped completely when the existing DACL already grants access.
    //
    // Note: Win32's SetSecurityInfo has no kernel compare-and-swap single-ACE
    // syscall; reading, modifying, and writing a DACL is inherently read-modify-write.
    // Whenever a DACL mutation is required, ChangeRule serializes all UnitFlow
    // launchers via the machine-wide per-path Global\ mutex, opens ONE pinned
    // CreateFileW handle (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT),
    // verifies non-reparse directly on that handle, reads FILE_BASIC_INFO.ChangeTime
    // and GetSecurityInfo(handle), builds writeAcl, immediately re-verifies
    // ChangeTime and GetSecurityInfo(handle) right before SetSecurityInfo(handle)
    // (retrying on any concurrent external ACL edit), preserves original NULL DACLs
    // on 1 -> 0 cleanup when no unrelated ACEs exist, and verifies post-write on
    // the same pinned handle that our invocation SID state and all unrelated ACEs
    // remain present verbatim.
    // [Pi R11 #6 + OC R11 #9 + Pi R12 #3] Never gate ChangeRule behind
    // Directory.Exists/File.Exists, which silently swallow ERROR_ACCESS_DENIED (5)
    // and transient Win32 I/O failures as false! Always open directly via pinned
    // CreateFileW and return early ONLY on ERROR_FILE_NOT_FOUND (2) /
    // ERROR_PATH_NOT_FOUND (3), propagating ERROR_ACCESS_DENIED (5) as
    // UnauthorizedAccessException and other errors as IOException so Provision
    // never skips Deny ACEs and Undo never deletes .acl journals while an ACE
    // remains! When removing an ACE (!add) with a non-empty expectedFileId and
    // path is missing (2/3), replaced (File-ID mismatch), reparse, or
    // access-denied (5), fall back to TryOpenPinnedHandleByNtfsFileId(...,
    // READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out pinnedHandle,
    // out byIdStatus) to remove the invocation-specific ACE on the renamed
    // directory, returning cleanly ONLY on ConfirmedDeletedOnMatchingVolume and
    // throwing fail-closed on VolumeUnavailable / 5 / IOException!
    static void ChangeRule(string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add, bool restoreNullDaclIfEmpty = false, string expectedFileId = null) {
      if (String.IsNullOrEmpty(path)) return;
      if (add && type == AccessControlType.Allow) {
        rights |= FileSystemRights.Synchronize;
      }
      string pathHash = !String.IsNullOrEmpty(expectedFileId)
        ? ComputeStateHashFromFileId(expectedFileId)
        : ComputePathStateHash(path);
      Serialized("Path-" + pathHash, delegate {
        SafeFileHandle handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        bool needByIdFallback = false;
        Exception directOpenError = null;
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          handle.Dispose();
          handle = null;
          if (!add && !String.IsNullOrEmpty(expectedFileId)) {
            needByIdFallback = true;
            if (openErr == 5)
              directOpenError = new UnauthorizedAccessException("Access denied opening pinned handle for DACL update on " + path);
            else if (openErr != 2 && openErr != 3)
              directOpenError = new IOException("Failed to open pinned handle for DACL update on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          } else {
            if (openErr == 2 || openErr == 3) return;
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied opening pinned handle for DACL update on " + path);
            throw new IOException("Failed to open pinned handle for DACL update on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        } else if (add && String.IsNullOrEmpty(expectedFileId)) {
          // [OC R12 #17 + DSH R15 #12] NEVER apply an ACE when expectedFileId is
          // empty! If a target was absent during pre-capture and materialized
          // before ChangeRule(add: true), or a caller omitted expectedFileId for
          // an existing target, fail closed BEFORE SetSecurityInfo so no ACE is
          // ever applied without a persisted verified File-ID in the .acl journal!
          handle.Dispose();
          handle = null;
          throw new IOException("Refusing to apply sandbox ACE without a persisted verified NTFS/ReFS File-ID on " + path);
        } else if (!String.IsNullOrEmpty(expectedFileId)) {
          try {
            string liveFileId;
            bool isReparse;
            bool gotFileId = TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse);
            if (isReparse) {
              if (!add) {
                handle.Dispose();
                handle = null;
                needByIdFallback = true;
              } else {
                throw new IOException("Reparse point in sandbox grant");
              }
            } else if (!gotFileId || String.IsNullOrEmpty(liveFileId) || !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
              if (!add) {
                // [OC R11 #9 + Pi R12 #3 + Pi R13 #2/#5] Target path was replaced
                // by a different object — fall back to OpenFileById to locate the
                // original renamed directory without touching the replacement!
                handle.Dispose();
                handle = null;
                needByIdFallback = true;
              } else {
                throw new IOException("Workspace NTFS File-ID mismatch applying sandbox ACE on " + path);
              }
            }
          } catch (UnauthorizedAccessException e) {
            if (handle != null) { handle.Dispose(); handle = null; }
            if (!add) {
              directOpenError = e;
              needByIdFallback = true;
            } else {
              throw;
            }
          } catch (IOException e) {
            if (handle != null) { handle.Dispose(); handle = null; }
            if (!add) {
              directOpenError = e;
              needByIdFallback = true;
            } else {
              throw;
            }
          } catch {
            if (handle != null) handle.Dispose();
            throw;
          }
        }
        if (needByIdFallback) {
          SafeFileHandle pinnedHandle;
          ByIdOpenStatus byIdStatus;
          if (TryOpenPinnedHandleByNtfsFileId(
              path, expectedFileId, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
              out pinnedHandle, out byIdStatus)) {
            handle = pinnedHandle;
          } else if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
            return;
          } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
            throw new IOException("Reparse point in sandbox grant removing invocation-specific sandbox ACE for File-ID " + expectedFileId + " on " + path);
          } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
            throw new IOException("Inconclusive or mismatched File-ID target removing invocation-specific sandbox ACE for File-ID " + expectedFileId + " on " + path);
          } else {
            if (directOpenError != null) throw directOpenError;
            throw new IOException("Target NTFS volume unavailable removing invocation-specific sandbox ACE for File-ID " + expectedFileId + " on " + path);
          }
        }
        using (handle) {
          uint basicInfoSize = (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct));
          FileBasicInfoStruct initBasic;
          if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out initBasic, basicInfoSize)) {
            int infoErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect handle attributes on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if ((initBasic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw new IOException("Reparse point in sandbox grant");
          bool dir = (initBasic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
          byte targetAceType = type == AccessControlType.Allow ? ACCESS_ALLOWED_ACE_TYPE : ACCESS_DENIED_ACE_TYPE;
          byte[] sidBytes = new byte[sid.BinaryLength];
          sid.GetBinaryForm(sidBytes, 0);
          IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
          try {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            for (int attempt = 0; attempt < 5; ++attempt) {
              FileBasicInfoStruct preBasic;
              if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out preBasic, basicInfoSize)) {
                int infoErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to read ChangeTime on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
              }
              if ((preBasic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                throw new IOException("Reparse point in sandbox grant");
              long preChangeTime = preBasic.ChangeTime;

              List<byte[]> beforeUnrelatedAces = null;
              List<byte[]> beforeAllAces = null;
              bool oldWasNullDacl = false;
              bool wroteNullDacl = false;
              bool occConflict = false;
              IntPtr owner, group, oldDacl, sacl, sd;
              uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out owner, out group, out oldDacl, out sacl, out sd);
              if (err != 0)
                throw new IOException("Failed to read DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
              try {
                ushort control; uint revision;
                uint secInfo = DACL_SECURITY_INFORMATION;
                if (GetSecurityDescriptorControl(sd, out control, out revision) && (control & SE_DACL_PROTECTED) != 0) {
                  secInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
                }
                oldWasNullDacl = oldDacl == IntPtr.Zero;
                if (!add && oldWasNullDacl) return;
                bool currentlyPresent = HasExplicitSidAce(oldDacl, sidPtr, targetAceType);
                if (!add && !currentlyPresent) return;
                beforeUnrelatedAces = SnapshotUnrelatedAces(oldDacl, sidPtr, targetAceType);
                beforeAllAces = SnapshotAllAces(oldDacl);
                IntPtr localFreeAcl = IntPtr.Zero;
                IntPtr hGlobalAcl = IntPtr.Zero;
                try {
                  IntPtr writeAcl;
                  if (add) {
                    var ea = new ExplicitAccessW {
                      grfAccessPermissions = unchecked((uint)rights),
                      grfAccessMode = type == AccessControlType.Allow ? GRANT_ACCESS : DENY_ACCESS,
                      grfInheritance = dir ? (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) : NO_INHERITANCE,
                      Trustee = new TrusteeW {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = 0,
                        TrusteeForm = TRUSTEE_IS_SID,
                        TrusteeType = TRUSTEE_IS_UNKNOWN,
                        ptstrName = sidPtr,
                      },
                    };
                    uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                    if (aclErr != 0)
                      throw new IOException("Failed to update DACL via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                    writeAcl = localFreeAcl;
                  } else if (type == AccessControlType.Allow) {
                    var ea = new ExplicitAccessW {
                      grfAccessPermissions = 0,
                      grfAccessMode = REVOKE_ACCESS,
                      grfInheritance = NO_INHERITANCE,
                      Trustee = new TrusteeW {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = 0,
                        TrusteeForm = TRUSTEE_IS_SID,
                        TrusteeType = TRUSTEE_IS_UNKNOWN,
                        ptstrName = sidPtr,
                      },
                    };
                    uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                    if (aclErr != 0)
                      throw new IOException("Failed to revoke sandbox ACE via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                    DeleteExplicitSidAces(localFreeAcl, sidPtr, targetAceType);
                    writeAcl = localFreeAcl;
                  } else {
                    AclSizeInfo info;
                    if (!GetAclInformation(oldDacl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
                      int e = Marshal.GetLastWin32Error();
                      throw new IOException("Failed to inspect DACL on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
                    }
                    int aclBytes = checked((int)(info.AclBytesInUse + info.AclBytesFree));
                    hGlobalAcl = Marshal.AllocHGlobal(aclBytes);
                    byte[] rawAcl = new byte[aclBytes];
                    Marshal.Copy(oldDacl, rawAcl, 0, aclBytes);
                    Marshal.Copy(rawAcl, 0, hGlobalAcl, aclBytes);
                    DeleteExplicitSidAces(hGlobalAcl, sidPtr, targetAceType);
                    writeAcl = hGlobalAcl;
                  }
                  if (!add && HasExplicitSidAce(writeAcl, sidPtr, targetAceType)) {
                    throw new IOException("Failed to remove invocation-specific sandbox ACE on " + path);
                  }

                  // Pre-write OCC re-verification on the exact pinned handle:
                  // re-read FILE_BASIC_INFO.ChangeTime and live DACL immediately
                  // before SetSecurityInfo so concurrent external ACL edits force
                  // a fresh rebuild instead of silently clobbering the new ACE.
                  FileBasicInfoStruct checkBasic;
                  if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out checkBasic, basicInfoSize)) {
                    int checkErr = Marshal.GetLastWin32Error();
                    throw new IOException("Failed to re-verify ChangeTime before DACL write on " + path + ": " + new Win32Exception(checkErr).Message, new Win32Exception(checkErr));
                  }
                  if ((checkBasic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                    throw new IOException("Reparse point in sandbox grant");
                  IntPtr cOwner, cGroup, checkDacl, cSacl, checkSd;
                  uint cErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                    out cOwner, out cGroup, out checkDacl, out cSacl, out checkSd);
                  if (cErr != 0)
                    throw new IOException("Failed to re-verify DACL before write on " + path + ": " + new Win32Exception((int)cErr).Message, new Win32Exception((int)cErr));
                  try {
                    ushort cControl; uint cRev;
                    uint checkSecInfo = DACL_SECURITY_INFORMATION;
                    if (GetSecurityDescriptorControl(checkSd, out cControl, out cRev) && (cControl & SE_DACL_PROTECTED) != 0) {
                      checkSecInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
                    }
                    bool checkIsNull = checkDacl == IntPtr.Zero;
                    if (checkBasic.ChangeTime != preChangeTime ||
                        checkSecInfo != secInfo ||
                        checkIsNull != oldWasNullDacl ||
                        (!checkIsNull && !AceListsEqualExact(beforeAllAces, SnapshotAllAces(checkDacl)))) {
                      occConflict = true;
                    }
                  } finally {
                    if (checkSd != IntPtr.Zero) LocalFree(checkSd);
                  }

                  if (!occConflict) {
                    // Preserve an original NULL DACL ("Everyone Full Control") on
                    // 1 -> 0 cleanup ONLY if no unrelated ACEs were added; never
                    // write an empty non-NULL ACL (which denies everyone!) instead.
                    if (!add && restoreNullDaclIfEmpty && beforeUnrelatedAces.Count == 0 && GetAclAceCount(writeAcl) == 0) {
                      wroteNullDacl = true;
                      uint setNullErr = SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,
                        IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                      if (setNullErr != 0)
                        throw new IOException("Failed to restore original NULL DACL on " + path + ": " + new Win32Exception((int)setNullErr).Message, new Win32Exception((int)setNullErr));
                    } else {
                      uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,
                        IntPtr.Zero, IntPtr.Zero, writeAcl, IntPtr.Zero);
                      if (setErr != 0)
                        throw new IOException("Failed to write DACL on " + path + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                    }
                  }
                } finally {
                  if (localFreeAcl != IntPtr.Zero) LocalFree(localFreeAcl);
                  if (hGlobalAcl != IntPtr.Zero) Marshal.FreeHGlobal(hGlobalAcl);
                }
              } finally {
                if (sd != IntPtr.Zero) LocalFree(sd);
              }
              if (occConflict) continue;
              IntPtr vOwner, vGroup, verifyDacl, vSacl, verifySd;
              uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out vOwner, out vGroup, out verifyDacl, out vSacl, out verifySd);
              if (vErr != 0)
                throw new IOException("Failed to verify DACL on " + path + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
              try {
                if (wroteNullDacl) {
                  if (verifyDacl == IntPtr.Zero || !HasExplicitSidAce(verifyDacl, sidPtr, targetAceType)) return;
                } else {
                  bool nowPresent = HasExplicitSidAce(verifyDacl, sidPtr, targetAceType);
                  if (add && type == AccessControlType.Deny && nowPresent) {
                    nowPresent = HasLeadingFullDeny(verifyDacl, sidPtr, dir);
                  }
                  List<byte[]> afterUnrelatedAces = SnapshotUnrelatedAces(verifyDacl, sidPtr, targetAceType);
                  if ((add ? nowPresent : !nowPresent) && AllUnrelatedAcesPreserved(beforeUnrelatedAces, afterUnrelatedAces)) return;
                }
              } finally {
                if (verifySd != IntPtr.Zero) LocalFree(verifySd);
              }
            }
            if (!add) throw new IOException("Failed to remove invocation-specific sandbox ACE on " + path);
            throw new IOException("Failed to apply invocation-specific sandbox ACE on " + path);
          } finally {
            Marshal.FreeHGlobal(sidPtr);
          }
        }
      });
    }

    // [Pi R12 #1 + Pi R13 #2] Read BOTH File-ID (128-bit FILE_ID_INFO on ReFS &
    // NTFS, or legacy 64-bit FID: strictly on confirmed NTFS) AND original
    // Mandatory Integrity Label from ONE SINGLE pinned non-reparse handle opened
    // via CreateFileW(READ_CONTROL | FILE_READ_ATTRIBUTES) -> verify non-reparse
    // & liveFileId == expectedFileId -> GetSecurityInfo(handle, LABEL_SECURITY_INFORMATION).
    // Eliminates TOCTOU between File-ID inspection and label capture with zero pathname calls!
    static string GetMandatoryLabelSddlPinned(string path, string expectedFileId, out string verifiedFileId) {
      verifiedFileId = null;
      if (String.IsNullOrEmpty(path))
        throw new IOException("Workspace path missing for mandatory label inspection");
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening workspace for mandatory label inspection: " + path);
          throw new IOException("Workspace path missing or unavailable for mandatory label inspection on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        string liveFileId;
        bool isReparse;
        bool gotFileId = TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse);
        if (isReparse)
          throw new IOException("Reparse point in sandbox grant");
        if (!String.IsNullOrEmpty(expectedFileId)) {
          if (!gotFileId || String.IsNullOrEmpty(liveFileId) || !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal))
            throw new IOException("Workspace NTFS File-ID mismatch during pinned mandatory label inspection on " + path);
        }
        verifiedFileId = liveFileId;
        IntPtr owner, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          out owner, out group, out dacl, out sacl, out sd);
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied reading workspace mandatory label: " + path);
        if (err != 0)
          throw new IOException("Failed to read workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        try {
          if (sacl == IntPtr.Zero) return "";
          IntPtr strPtr; uint strLen;
          Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
          try {
            if (strPtr == IntPtr.Zero) return "";
            string sddl = Marshal.PtrToStringUni(strPtr);
            return sddl != null ? sddl : "";
          } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    static string GetMandatoryLabelSddlPinned(string path, string expectedFileId) {
      string verifiedFileId;
      return GetMandatoryLabelSddlPinned(path, expectedFileId, out verifiedFileId);
    }

    static string GetMandatoryLabelSddl(string path) {
      string verifiedFileId;
      return GetMandatoryLabelSddlPinned(path, null, out verifiedFileId);
    }

    // [OC R13 #12] Read the live Mandatory Integrity Label SDDL directly from
    // an ALREADY-OPEN pinned handle (opened with READ_CONTROL). Fails closed on
    // access denied (5) or transient GetSecurityInfo errors.
    static string ReadMandatoryLabelSddlFromHandle(SafeFileHandle handle, string pathHint) {
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied reading workspace mandatory label: " + pathHint);
      if (err != 0)
        throw new IOException("Failed to read workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (sacl == IntPtr.Zero) return "";
        IntPtr strPtr; uint strLen;
        Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
        try {
          if (strPtr == IntPtr.Zero) return "";
          string sddl = Marshal.PtrToStringUni(strPtr);
          return sddl != null ? sddl : "";
        } finally {
          if (strPtr != IntPtr.Zero) LocalFree(strPtr);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // A Low Integrity (S-1-16-4096) restricted token cannot write to a Medium
    // integrity NTFS/ReFS workspace under Windows MIC even when the DACL grants
    // Modify. Apply a Low Integrity SYSTEM_MANDATORY_LABEL_ACE only to the
    // writable workspace (leaving outside/denied paths at Medium integrity) and
    // restore the original label on release or crash recovery.
    // [OC R10 #6 + Pi R13 #2] Strictly require a verified non-empty File-ID
    // (128-bit FILE_ID_INFO on ReFS/NTFS) on a pinned CreateFileW handle BEFORE
    // lowering workspace integrity to Low so final release/recovery can ALWAYS
    // verify identity and restore the label!
    static void SetLowIntegrityLabel(string path, string expectedFileId = null) {
      string verifiedFileId;
      if (!TryGetNtfsFileIdentityStrict(path, expectedFileId, out verifiedFileId) || String.IsNullOrEmpty(verifiedFileId))
        throw new IOException("Cannot apply Low Integrity mandatory label without a verified NTFS File-ID on " + path);
      if (!String.IsNullOrEmpty(expectedFileId) && !String.Equals(verifiedFileId, expectedFileId, StringComparison.Ordinal))
        throw new IOException("Workspace NTFS File-ID mismatch before applying Low Integrity mandatory label on " + path);
      string targetFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : verifiedFileId;
      string pathHash = ComputeStateHashFromFileId(targetFileId);
      Serialized("Path-" + pathHash, delegate {
        using (SafeFileHandle handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero)) {
          if (handle.IsInvalid) {
            int openErr = Marshal.GetLastWin32Error();
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied opening workspace for Low Integrity mandatory label: " + path);
            throw new IOException("Workspace directory missing or unavailable for Low Integrity mandatory label: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          FileBasicInfoStruct basicInfo;
          if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out basicInfo, (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct)))) {
            int infoErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to verify workspace handle attributes before applying Low Integrity mandatory label on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw new IOException("Reparse point in sandbox grant");
          if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            throw new IOException("Workspace directory missing for Low Integrity mandatory label");
          string pinnedFileId;
          bool isReparse;
          if (!TryGetHandleFileIdentity(handle, targetFileId, true, out pinnedFileId, out isReparse)) {
            if (isReparse) throw new IOException("Reparse point in sandbox grant");
            throw new IOException("Cannot apply Low Integrity mandatory label: workspace NTFS File-ID could not be verified on pinned handle for " + path);
          }
          if (String.IsNullOrEmpty(pinnedFileId) ||
              !String.Equals(pinnedFileId, targetFileId, StringComparison.Ordinal) ||
              (!String.IsNullOrEmpty(expectedFileId) && !String.Equals(pinnedFileId, expectedFileId, StringComparison.Ordinal)))
            throw new IOException("Cannot apply Low Integrity mandatory label: workspace NTFS File-ID could not be verified on pinned handle for " + path);
          var low = new SecurityIdentifier("S-1-16-4096");
          byte[] sidBytes = new byte[low.BinaryLength];
          low.GetBinaryForm(sidBytes, 0);
          int aclSize = ((16 + sidBytes.Length + 3) & ~3);
          IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
          IntPtr aclPtr = Marshal.AllocHGlobal(aclSize);
          try {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            if (!InitializeAcl(aclPtr, (uint)aclSize, ACL_REVISION)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to initialize Low Integrity mandatory label ACL: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            if (!AddMandatoryAce(aclPtr, ACL_REVISION, CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, sidPtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to build Low Integrity SYSTEM_MANDATORY_LABEL_ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
              IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, aclPtr);
            if (err == 5)
              throw new UnauthorizedAccessException("Access denied applying Low Integrity mandatory label (S-1-16-4096) to workspace: " + path);
            if (err != 0)
              throw new IOException("Failed to apply Low Integrity mandatory label (S-1-16-4096) to workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
          } finally {
            Marshal.FreeHGlobal(aclPtr);
            Marshal.FreeHGlobal(sidPtr);
          }
        }
      });
    }

    sealed class ParsedFileIdentity {
      public bool IsExtended128;
      public ulong VolumeSerial64;
      public uint LegacyVolumeSerial32;
      public uint LegacyFileIndexHigh;
      public uint LegacyFileIndexLow;
      public FILE_ID_128 ExtendedFileId;
    }

    static int HexNibble(char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    }

    static bool IsStrictHexString(string value, int expectedLength) {
      if (String.IsNullOrEmpty(value) || value.Length != expectedLength) return false;
      for (int i = 0; i < value.Length; ++i) {
        if (HexNibble(value[i]) < 0) return false;
      }
      return true;
    }

    static bool TryParseHexBytes(string hex, int expectedByteCount, out byte[] bytes) {
      bytes = null;
      if (!IsStrictHexString(hex, expectedByteCount * 2)) return false;
      byte[] result = new byte[expectedByteCount];
      for (int i = 0; i < expectedByteCount; ++i) {
        int hi = HexNibble(hex[i * 2]);
        int lo = HexNibble(hex[i * 2 + 1]);
        result[i] = (byte)((hi << 4) | lo);
      }
      bytes = result;
      return true;
    }

    static bool IsLegacyFileIdentityFormat(string fileId) {
      return !String.IsNullOrEmpty(fileId) && fileId.StartsWith("FID:", StringComparison.Ordinal);
    }

    static bool IsExtendedFileIdentityFormat(string fileId) {
      return !String.IsNullOrEmpty(fileId) && fileId.StartsWith("FID128:", StringComparison.Ordinal);
    }

    // [Pi R13 #2] Format 128-bit FILE_ID_INFO unambiguously as
    // "FID128:<16-hex-vol>:<32-hex-id>" (full 64-bit VolumeSerialNumber +
    // 16-byte FILE_ID_128) for ReFS and NTFS. Require a nonzero 16-byte object
    // ID independently of volume serial (A1 zero-ID guard).
    static string FormatExtendedFileIdentity(FILE_ID_INFO info) {
      if (info.FileId.IsZero()) return null;
      byte[] idBytes = info.FileId.ToBytes();
      var sb = new StringBuilder(7 + 16 + 1 + 32);
      sb.Append("FID128:");
      sb.Append(info.VolumeSerialNumber.ToString("x16", CultureInfo.InvariantCulture));
      sb.Append(':');
      for (int i = 0; i < idBytes.Length; ++i) {
        sb.Append(idBytes[i].ToString("x2", CultureInfo.InvariantCulture));
      }
      return sb.ToString();
    }

    static bool TryParseExtendedFileIdentity(string fileId, out ulong volSerial64, out FILE_ID_128 extendedId) {
      volSerial64 = 0;
      extendedId = new FILE_ID_128();
      if (!IsExtendedFileIdentityFormat(fileId)) return false;
      string[] parts = fileId.Split(':');
      if (parts.Length != 3) return false;
      if (!IsStrictHexString(parts[1], 16)) return false;
      if (!UInt64.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out volSerial64)) return false;
      byte[] idBytes;
      if (!TryParseHexBytes(parts[2], 16, out idBytes)) return false;
      extendedId = FILE_ID_128.FromBytes(idBytes);
      return !extendedId.IsZero();
    }

    static bool TryParseNtfsFileIdentity(string fileId, out uint volSerial, out uint fileIndexHigh, out uint fileIndexLow) {
      volSerial = 0;
      fileIndexHigh = 0;
      fileIndexLow = 0;
      if (!IsLegacyFileIdentityFormat(fileId)) return false;
      string[] parts = fileId.Split(':');
      if (parts.Length != 4) return false;
      if (!IsStrictHexString(parts[1], 8) || !IsStrictHexString(parts[2], 8) || !IsStrictHexString(parts[3], 8)) return false;
      if (!UInt32.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out volSerial)) return false;
      if (!UInt32.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out fileIndexHigh)) return false;
      if (!UInt32.TryParse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out fileIndexLow)) return false;
      return fileIndexHigh != 0u || fileIndexLow != 0u;
    }

    static bool TryParseFileIdentity(string fileId, out ParsedFileIdentity parsed) {
      parsed = null;
      if (String.IsNullOrEmpty(fileId)) return false;
      if (IsExtendedFileIdentityFormat(fileId)) {
        ulong volSerial64;
        FILE_ID_128 extId;
        if (!TryParseExtendedFileIdentity(fileId, out volSerial64, out extId)) return false;
        parsed = new ParsedFileIdentity {
          IsExtended128 = true,
          VolumeSerial64 = volSerial64,
          ExtendedFileId = extId,
        };
        return true;
      }
      if (IsLegacyFileIdentityFormat(fileId)) {
        uint volSerial32, hi, lo;
        if (!TryParseNtfsFileIdentity(fileId, out volSerial32, out hi, out lo)) return false;
        parsed = new ParsedFileIdentity {
          IsExtended128 = false,
          LegacyVolumeSerial32 = volSerial32,
          LegacyFileIndexHigh = hi,
          LegacyFileIndexLow = lo,
        };
        return true;
      }
      return false;
    }

    static bool TryGetHandleFileSystemName(SafeFileHandle handle, out string fsName, out int win32Error) {
      fsName = null;
      win32Error = 0;
      if (handle == null || handle.IsInvalid) return false;
      uint serial, maxCompLen, fsFlags;
      var fsBuf = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxCompLen, out fsFlags, fsBuf, (uint)fsBuf.Capacity)) {
        win32Error = Marshal.GetLastWin32Error();
        return false;
      }
      fsName = fsBuf.ToString();
      return !String.IsNullOrEmpty(fsName);
    }

    // [OC R13 #11] Query the volume filesystem name directly on an ALREADY-OPEN
    // pinned handle via GetVolumeInformationByHandleW. NEVER treat ANY failure
    // (INCLUDING Win32 errors 2, 3, 123, or an empty filesystem name!) as
    // "definitive path absence" — the handle is already open! Throw
    // UnauthorizedAccessException (err 5) or IOException fail-closed!
    static string GetHandleFileSystemNameStrict(SafeFileHandle handle, string contextPath) {
      string fsName;
      int fsErr;
      if (!TryGetHandleFileSystemName(handle, out fsName, out fsErr) || String.IsNullOrEmpty(fsName)) {
        string suffix = !String.IsNullOrEmpty(contextPath) ? (" for " + contextPath) : " on handle";
        if (fsErr == 5)
          throw new UnauthorizedAccessException("Access denied reading volume filesystem name via GetVolumeInformationByHandleW" + suffix);
        throw new IOException(
          "Indeterminate volume filesystem type from GetVolumeInformationByHandleW" + suffix + ": " +
          (fsErr != 0 ? new Win32Exception(fsErr).Message : "empty filesystem name"),
          fsErr != 0 ? new Win32Exception(fsErr) : null);
      }
      return fsName;
    }

    // [Pi R13 #2 + OC R13 #10 + OC R13 #11] Unified handle-pinned File-ID capture
    // & filesystem guard:
    // - Inspects FileBasicInfo on handle to detect FILE_ATTRIBUTE_REPARSE_POINT.
    // - Queries volume filesystem name strictly via GetHandleFileSystemNameStrict
    //   (failing closed on ANY GetVolumeInformationByHandleW failure including
    //   Win32 errors 2, 3, 123, 5, or an empty filesystem name!).
    // - On confirmed "NTFS": uses the 64-bit NTFS File Reference Number
    //   ("FID:<vol32>:<hi>:<lo>", guaranteed 100% unique on NTFS per MS-FSCC!) as
    //   the SINGLE canonical primary File-ID so pre-upgrade and upgraded binaries
    //   share ONE state-<fid64>.json in BOTH old -> new AND new -> old orders!
    //   Still verifies 128-bit "FID128:..." when expectedFileId is explicitly
    //   "FID128:..." (to adopt/retire any stray intermediate R12 files/journals).
    // - On confirmed "ReFS": STRICTLY REQUIRES 128-bit GetFileInformationByHandleEx(FileIdInfo)
    //   ("FID128:<16-hex-vol>:<32-hex-id>"); NEVER falls back to 64-bit
    //   BY_HANDLE_FILE_INFORMATION and ALWAYS rejects legacy 64-bit "FID:" IDs!
    static bool TryGetHandleFileIdentity(
        SafeFileHandle handle,
        string expectedFileId,
        bool strictErrors,
        out string identity,
        out bool isReparse,
        string contextPath = null) {
      identity = null;
      isReparse = false;
      if (handle == null || handle.IsInvalid) return false;
      FileBasicInfoStruct basicInfo;
      if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out basicInfo, (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct)))) {
        int basicErr = Marshal.GetLastWin32Error();
        if (strictErrors) {
          if (basicErr == 5)
            throw new UnauthorizedAccessException("Access denied reading handle basic attributes");
          throw new IOException("Transient failure reading handle basic attributes: " + new Win32Exception(basicErr).Message, new Win32Exception(basicErr));
        }
        return false;
      }
      if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        isReparse = true;
        return false;
      }
      string fsName = GetHandleFileSystemNameStrict(handle, contextPath);
      bool isReFS = String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
      bool isNtfs = String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);

      if (IsLegacyFileIdentityFormat(expectedFileId) || (isNtfs && String.IsNullOrEmpty(expectedFileId))) {
        // 64-bit NTFS File Reference Number ("FID:<vol32>:<hi>:<lo>") is the
        // SINGLE canonical primary File-ID strictly on confirmed "NTFS" volumes —
        // NEVER permitted on ReFS or unconfirmed filesystems!
        if (!isNtfs) {
          return false;
        }
        ByHandleFileInformation legacyInfo;
        if (!GetFileInformationByHandle(handle, out legacyInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (strictErrors) {
            if (infoErr == 5)
              throw new UnauthorizedAccessException("Access denied reading NTFS File-ID on handle");
            throw new IOException("Transient failure reading NTFS File-ID on handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          return false;
        }
        string legacyFormatted = FormatNtfsFileIdentity(legacyInfo);
        if (String.IsNullOrEmpty(legacyFormatted)) return false;
        identity = legacyFormatted;
        return true;
      }

      FILE_ID_INFO idInfo;
      if (GetFileInformationByHandleEx(handle, FileIdInfo, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
        string extFormatted = FormatExtendedFileIdentity(idInfo);
        if (!String.IsNullOrEmpty(extFormatted)) {
          identity = extFormatted;
          return true;
        }
        if (isReFS) {
          if (strictErrors)
            throw new IOException("ReFS handle returned zero 128-bit FILE_ID_INFO; refusing 64-bit fallback");
          return false;
        }
      } else {
        int idErr = Marshal.GetLastWin32Error();
        if (isReFS) {
          if (strictErrors) {
            if (idErr == 5)
              throw new UnauthorizedAccessException("Access denied reading 128-bit FILE_ID_INFO on ReFS handle");
            throw new IOException("Failed to read required 128-bit FILE_ID_INFO on ReFS handle: " + new Win32Exception(idErr).Message, new Win32Exception(idErr));
          }
          return false;
        }
        if (strictErrors) {
          if (idErr == 5)
            throw new UnauthorizedAccessException("Access denied reading 128-bit FILE_ID_INFO on handle");
          if (idErr != 1 && idErr != 50 && idErr != 87)
            throw new IOException("Transient failure reading 128-bit FILE_ID_INFO on handle: " + new Win32Exception(idErr).Message, new Win32Exception(idErr));
        }
        return false;
      }
      return false;
    }

    // [DSH R16 #13] Verify on an ALREADY-OPEN pinned handle that it is NOT a
    // reparse point and its live NTFS/ReFS File-ID matches expectedFileId
    // verbatim (rejecting A -> B directory replacements fail-closed before
    // registering any holder or mutating security state!).
    static bool HandleMatchesExpectedFileIdentity(
        SafeFileHandle handle,
        string expectedFileId,
        out string liveFileId,
        out bool isReparse,
        string contextPath = null) {
      liveFileId = null;
      isReparse = false;
      if (handle == null || handle.IsInvalid || String.IsNullOrEmpty(expectedFileId)) return false;
      bool gotId = TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse, contextPath);
      if (isReparse) return false;
      return gotId && !String.IsNullOrEmpty(liveFileId) &&
        String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal);
    }

    // [OC R12 #14 + OC R13 #10 + OC R13 #11] On confirmed "NTFS" volumes
    // (GetHandleFileSystemNameStrict == "NTFS"), derive the peer File-ID
    // ("FID128:..." when anchorFileId is canonical 64-bit NTFS "FID:...", OR
    // canonical 64-bit "FID:..." when anchorFileId is stray intermediate
    // "FID128:...") from the SAME pinned handle so any stray intermediate R12
    // 128-bit NTFS state files are discovered, merged into the single canonical
    // 64-bit NTFS state-<fid64>.json, and retired cleanly. ReFS volumes ALWAYS
    // return false (strictly 128-bit ONLY!). Fails closed on ANY
    // GetVolumeInformationByHandleW error (including 2, 3, 123, 5, or empty)!
    static bool TryGetHandleNtfsUpgradePeerFileId(
        SafeFileHandle handle,
        string anchorFileId,
        bool strictErrors,
        out string peerFileId,
        string contextPath = null) {
      peerFileId = null;
      if (handle == null || handle.IsInvalid || String.IsNullOrEmpty(anchorFileId)) return false;
      string fsName = GetHandleFileSystemNameStrict(handle, contextPath);
      if (!String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      if (IsExtendedFileIdentityFormat(anchorFileId)) {
        ByHandleFileInformation legacyInfo;
        if (!GetFileInformationByHandle(handle, out legacyInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (strictErrors) {
            if (infoErr == 5)
              throw new UnauthorizedAccessException("Access denied reading NTFS File-ID on handle");
            throw new IOException("Transient failure reading NTFS File-ID on handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          return false;
        }
        string legacyId = FormatNtfsFileIdentity(legacyInfo);
        if (!String.IsNullOrEmpty(legacyId) && !String.Equals(legacyId, anchorFileId, StringComparison.Ordinal)) {
          peerFileId = legacyId;
          return true;
        }
        return false;
      }
      if (IsLegacyFileIdentityFormat(anchorFileId)) {
        FILE_ID_INFO idInfo;
        if (!GetFileInformationByHandleEx(handle, FileIdInfo, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
          int idErr = Marshal.GetLastWin32Error();
          if (strictErrors) {
            if (idErr == 5)
              throw new UnauthorizedAccessException("Access denied reading 128-bit FILE_ID_INFO on NTFS handle");
            if (idErr != 1 && idErr != 50 && idErr != 87)
              throw new IOException("Transient failure reading 128-bit FILE_ID_INFO on NTFS handle: " + new Win32Exception(idErr).Message, new Win32Exception(idErr));
          }
          return false;
        }
        string extId = FormatExtendedFileIdentity(idInfo);
        if (!String.IsNullOrEmpty(extId) && !String.Equals(extId, anchorFileId, StringComparison.Ordinal)) {
          peerFileId = extId;
          return true;
        }
        return false;
      }
      return false;
    }

    static bool FileIdMatchesLiveOrLegacyNtfs(string candidateFileId, string primaryFileId, string peerNtfsFileId) {
      if (String.IsNullOrEmpty(candidateFileId)) return false;
      if (!String.IsNullOrEmpty(primaryFileId) && String.Equals(candidateFileId, primaryFileId, StringComparison.Ordinal)) {
        return true;
      }
      if (!String.IsNullOrEmpty(peerNtfsFileId) && String.Equals(candidateFileId, peerNtfsFileId, StringComparison.Ordinal)) {
        return true;
      }
      return false;
    }

    // [OC R13 #10] Select the single canonical File-ID:
    // - Confirmed NTFS 64-bit FRN ("FID:<vol32>:<hi>:<lo>") whenever present
    //   (strictly NTFS-only; ReFS never produces or admits "FID:"), so pre-upgrade
    //   and upgraded binaries share ONE single state-<fid64>.json in BOTH old->new
    //   and new->old launch orders;
    // - 128-bit "FID128:..." on ReFS (and as fallback when only FID128 is present).
    static string PreferCanonicalFileId(string a, string b) {
      if (IsLegacyFileIdentityFormat(a)) return a;
      if (IsLegacyFileIdentityFormat(b)) return b;
      if (IsExtendedFileIdentityFormat(a)) return a;
      if (IsExtendedFileIdentityFormat(b)) return b;
      return !String.IsNullOrEmpty(a) ? a : (b != null ? b : "");
    }

    static string PickExtendedFileId(string a, string b) {
      if (IsExtendedFileIdentityFormat(a)) return a;
      if (IsExtendedFileIdentityFormat(b)) return b;
      return null;
    }

    static string TryResolveVolumeRootForPath(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      string full;
      try {
        full = PreserveExactFullPath(path);
      } catch (Exception) {
        return null;
      }
      string cursor = full;
      for (int depth = 0; depth < 64 && !String.IsNullOrEmpty(cursor); ++depth) {
        int cap = Math.Max(cursor.Length + 16, 1024);
        var volBuf = new StringBuilder(cap);
        if (GetVolumePathNameW(cursor, volBuf, (uint)cap) && volBuf.Length > 0) {
          return volBuf.ToString();
        }
        string parent = Path.GetDirectoryName(cursor);
        if (String.IsNullOrEmpty(parent) || String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) {
          break;
        }
        cursor = parent;
      }
      string root = Path.GetPathRoot(full);
      return !String.IsNullOrEmpty(root) ? root : null;
    }

    enum VolumeMatchResult {
      Matched,
      ProvenNonMatching,
      Unresolved,
    }

    static bool TryGetVolumeSerial(string volumeRoot, out uint serialNumber) {
      string fsName;
      int win32Error;
      return TryGetVolumeSerialAndFs(volumeRoot, out serialNumber, out fsName, out win32Error);
    }

    static bool TryGetVolumeSerialAndFs(string volumeRoot, out uint serialNumber, out string fileSystemName) {
      int win32Error;
      return TryGetVolumeSerialAndFs(volumeRoot, out serialNumber, out fileSystemName, out win32Error);
    }

    static bool TryGetVolumeSerialAndFs(string volumeRoot, out uint serialNumber, out string fileSystemName, out int win32Error) {
      serialNumber = 0;
      fileSystemName = null;
      win32Error = 0;
      if (String.IsNullOrEmpty(volumeRoot)) return false;
      string rootWithSlash = volumeRoot.EndsWith("\\", StringComparison.Ordinal) ? volumeRoot : (volumeRoot + "\\");
      uint maxCompLen, fsFlags;
      var fsBuf = new StringBuilder(64);
      if (!GetVolumeInformationW(rootWithSlash, null, 0, out serialNumber, out maxCompLen, out fsFlags, fsBuf, (uint)fsBuf.Capacity)) {
        win32Error = Marshal.GetLastWin32Error();
        return false;
      }
      fileSystemName = fsBuf.ToString();
      if (String.IsNullOrEmpty(fileSystemName)) {
        return false;
      }
      return true;
    }

    static bool TryGetVolumeIdentityInfo(
        string volumeRoot,
        out ulong volumeSerial64,
        out bool hasVolumeSerial64,
        out uint volumeSerial32,
        out string fileSystemName,
        out int handleErr,
        out int fileIdInfoErr) {
      volumeSerial64 = 0;
      hasVolumeSerial64 = false;
      volumeSerial32 = 0;
      fileSystemName = null;
      handleErr = 0;
      fileIdInfoErr = 0;
      if (String.IsNullOrEmpty(volumeRoot)) return false;
      string rootWithSlash = volumeRoot.EndsWith("\\", StringComparison.Ordinal) ? volumeRoot : (volumeRoot + "\\");
      using (SafeFileHandle volHandle = CreateFileW(
        rootWithSlash,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        IntPtr.Zero)) {
        if (volHandle.IsInvalid) {
          handleErr = Marshal.GetLastWin32Error();
          return false;
        }
        uint maxCompLen, fsFlags;
        var fsBuf = new StringBuilder(64);
        if (!GetVolumeInformationByHandleW(volHandle, null, 0, out volumeSerial32, out maxCompLen, out fsFlags, fsBuf, (uint)fsBuf.Capacity)) {
          handleErr = Marshal.GetLastWin32Error();
          return false;
        }
        fileSystemName = fsBuf.ToString();
        if (String.IsNullOrEmpty(fileSystemName)) {
          return false;
        }
        FILE_ID_INFO idInfo;
        if (GetFileInformationByHandleEx(volHandle, FileIdInfo, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
          volumeSerial64 = idInfo.VolumeSerialNumber;
          hasVolumeSerial64 = true;
        } else {
          fileIdInfoErr = Marshal.GetLastWin32Error();
        }
        return true;
      }
    }

    static bool TryGetVolumeIdentityInfo(
        string volumeRoot,
        out ulong volumeSerial64,
        out bool hasVolumeSerial64,
        out uint volumeSerial32,
        out string fileSystemName) {
      int handleErr, fileIdInfoErr;
      return TryGetVolumeIdentityInfo(volumeRoot, out volumeSerial64, out hasVolumeSerial64, out volumeSerial32, out fileSystemName, out handleErr, out fileIdInfoErr);
    }

    static VolumeMatchResult InspectVolumeExpectedSerial(
        string normalizedRoot,
        ulong expectedVolSerial,
        bool extended128,
        out Exception accessError) {
      accessError = null;
      ulong candSerial64;
      bool hasCandSerial64;
      uint candSerial32;
      string candFsName;
      int handleErr;
      int fileIdInfoErr;
      if (TryGetVolumeIdentityInfo(normalizedRoot, out candSerial64, out hasCandSerial64, out candSerial32, out candFsName, out handleErr, out fileIdInfoErr)) {
        if (extended128) {
          if (!String.Equals(candFsName, "NTFS", StringComparison.OrdinalIgnoreCase) &&
              !String.Equals(candFsName, "ReFS", StringComparison.OrdinalIgnoreCase)) {
            return VolumeMatchResult.ProvenNonMatching;
          }
          if (hasCandSerial64) {
            return candSerial64 == expectedVolSerial
              ? VolumeMatchResult.Matched
              : VolumeMatchResult.ProvenNonMatching;
          }
          if (fileIdInfoErr == 5) {
            accessError = new UnauthorizedAccessException("Access denied reading 64-bit VolumeSerialNumber on mounted volume " + normalizedRoot + " for OpenFileById");
          }
          return VolumeMatchResult.Unresolved;
        }
        // [Pi R13 #2] Legacy 64-bit FID: is strictly allowed ONLY on confirmed
        // "NTFS" volumes — NEVER on ReFS!
        if (!String.Equals(candFsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
          return VolumeMatchResult.ProvenNonMatching;
        }
        return candSerial32 == unchecked((uint)expectedVolSerial)
          ? VolumeMatchResult.Matched
          : VolumeMatchResult.ProvenNonMatching;
      }
      uint fallbackSerial32;
      string fallbackFsName;
      int volInfoErr;
      if (TryGetVolumeSerialAndFs(normalizedRoot, out fallbackSerial32, out fallbackFsName, out volInfoErr)) {
        if (extended128) {
          if (!String.Equals(fallbackFsName, "NTFS", StringComparison.OrdinalIgnoreCase) &&
              !String.Equals(fallbackFsName, "ReFS", StringComparison.OrdinalIgnoreCase)) {
            return VolumeMatchResult.ProvenNonMatching;
          }
          if (handleErr == 5) {
            accessError = new UnauthorizedAccessException("Access denied opening mounted volume " + normalizedRoot + " for 64-bit VolumeSerialNumber inspection");
          }
          return VolumeMatchResult.Unresolved;
        }
        if (!String.Equals(fallbackFsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
          return VolumeMatchResult.ProvenNonMatching;
        }
        return fallbackSerial32 == unchecked((uint)expectedVolSerial)
          ? VolumeMatchResult.Matched
          : VolumeMatchResult.ProvenNonMatching;
      }
      if (handleErr == 5 || volInfoErr == 5) {
        accessError = new UnauthorizedAccessException("Access denied inspecting mounted volume " + normalizedRoot + " for OpenFileById");
      }
      return VolumeMatchResult.Unresolved;
    }

    static bool VolumeMatchesExpectedSerial(string normalizedRoot, ulong expectedVolSerial, bool extended128) {
      ulong candSerial64;
      bool hasCandSerial64;
      uint candSerial32;
      string candFsName;
      if (TryGetVolumeIdentityInfo(normalizedRoot, out candSerial64, out hasCandSerial64, out candSerial32, out candFsName)) {
        if (extended128) {
          return hasCandSerial64 && candSerial64 == expectedVolSerial;
        }
        // [Pi R13 #2] Legacy 64-bit FID: is strictly allowed ONLY on confirmed
        // "NTFS" volumes — NEVER on ReFS!
        return String.Equals(candFsName, "NTFS", StringComparison.OrdinalIgnoreCase) &&
               candSerial32 == unchecked((uint)expectedVolSerial);
      }
      if (!extended128) {
        uint fallbackSerial32;
        string fallbackFsName;
        if (TryGetVolumeSerialAndFs(normalizedRoot, out fallbackSerial32, out fallbackFsName)) {
          return String.Equals(fallbackFsName, "NTFS", StringComparison.OrdinalIgnoreCase) &&
                 fallbackSerial32 == unchecked((uint)expectedVolSerial);
        }
      }
      return false;
    }

    static string TryCanonicalizeVolumeGuidRoot(string volumeRoot) {
      if (String.IsNullOrEmpty(volumeRoot)) return null;
      string normalized = volumeRoot.EndsWith("\\", StringComparison.Ordinal) ? volumeRoot : (volumeRoot + "\\");
      if (normalized.StartsWith(@"\\?\Volume", StringComparison.OrdinalIgnoreCase) &&
          normalized.Length > 12 && normalized[10] == '{' &&
          normalized.EndsWith("}\\", StringComparison.Ordinal)) {
        return normalized;
      }
      var volGuidBuf = new StringBuilder(256);
      if (GetVolumeNameForVolumeMountPointW(normalized, volGuidBuf, (uint)volGuidBuf.Capacity) && volGuidBuf.Length > 0) {
        string guid = volGuidBuf.ToString();
        return guid.EndsWith("\\", StringComparison.Ordinal) ? guid : (guid + "\\");
      }
      return null;
    }

    // [Pi R12 #2 + Pi R13 #2 + Scheme A3 + P1-1] Locate ALL distinct mounted
    // volume roots matching expectedVolSerial (full 64-bit
    // FILE_ID_INFO.VolumeSerialNumber when extended128 == true, or
    // confirmed-NTFS 32-bit serial for legacy FID:):
    // check pathHint's volume first, AND ALWAYS enumerate ALL mounted volumes
    // via FindFirstVolumeW / FindNextVolumeW / FindVolumeClose (throwing on any
    // non-ERROR_NO_MORE_FILES enumeration error!), deduplicating by canonical
    // volume GUID root (GetVolumeNameForVolumeMountPointW). Distinguishes
    // proven non-matching volumes from unreadable/failing candidate volumes via
    // sawUnresolvedCandidateVolume and enumAccessError so an unreadable volume
    // can NEVER disappear from uniqueness adjudication!
    static List<string> FindMountedVolumesMatchingSerial(
        string pathHint,
        ulong expectedVolSerial,
        bool extended128,
        out bool sawUnresolvedCandidateVolume,
        out Exception enumAccessError) {
      sawUnresolvedCandidateVolume = false;
      enumAccessError = null;
      var matches = new List<string>();
      var seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
      string hintedRoot = TryResolveVolumeRootForPath(pathHint);
      if (!String.IsNullOrEmpty(hintedRoot)) {
        string normalizedHint = hintedRoot.EndsWith("\\", StringComparison.Ordinal) ? hintedRoot : (hintedRoot + "\\");
        Exception hintAccessErr;
        VolumeMatchResult hintRes = InspectVolumeExpectedSerial(normalizedHint, expectedVolSerial, extended128, out hintAccessErr);
        if (hintRes == VolumeMatchResult.Matched) {
          string canonicalHint = TryCanonicalizeVolumeGuidRoot(normalizedHint);
          string dedupKey = !String.IsNullOrEmpty(canonicalHint) ? canonicalHint : normalizedHint;
          if (!seen.ContainsKey(dedupKey)) {
            seen[dedupKey] = true;
            matches.Add(normalizedHint);
          }
        }
      }
      var volNameBuf = new StringBuilder(1024);
      IntPtr findHandle = FindFirstVolumeW(volNameBuf, (uint)volNameBuf.Capacity);
      if (findHandle == IntPtr.Zero || findHandle == INVALID_HANDLE_VALUE) {
        int firstErr = Marshal.GetLastWin32Error();
        if (firstErr == 5) {
          throw new UnauthorizedAccessException("Access denied enumerating mounted volumes via FindFirstVolumeW");
        }
        if (firstErr != 18) { // ERROR_NO_MORE_FILES
          throw new IOException("Failed to enumerate mounted volumes via FindFirstVolumeW: " + new Win32Exception(firstErr).Message, new Win32Exception(firstErr));
        }
      } else {
        try {
          while (true) {
            string volGuidPath = volNameBuf.ToString();
            if (!String.IsNullOrEmpty(volGuidPath)) {
              string normalizedVol = volGuidPath.EndsWith("\\", StringComparison.Ordinal) ? volGuidPath : (volGuidPath + "\\");
              string canonicalVol = TryCanonicalizeVolumeGuidRoot(normalizedVol);
              string dedupKey = !String.IsNullOrEmpty(canonicalVol) ? canonicalVol : normalizedVol;
              if (!seen.ContainsKey(dedupKey)) {
                Exception volAccessErr;
                VolumeMatchResult volRes = InspectVolumeExpectedSerial(normalizedVol, expectedVolSerial, extended128, out volAccessErr);
                if (volRes == VolumeMatchResult.Matched) {
                  seen[dedupKey] = true;
                  matches.Add(normalizedVol);
                } else if (volRes == VolumeMatchResult.Unresolved) {
                  sawUnresolvedCandidateVolume = true;
                  if (volAccessErr != null && enumAccessError == null) {
                    enumAccessError = volAccessErr;
                  }
                }
              }
            }
            volNameBuf = new StringBuilder(1024);
            if (!FindNextVolumeW(findHandle, volNameBuf, (uint)volNameBuf.Capacity)) {
              int nextErr = Marshal.GetLastWin32Error();
              if (nextErr != 18) { // ERROR_NO_MORE_FILES
                throw new IOException("Failed to enumerate mounted volumes via FindNextVolumeW: " + new Win32Exception(nextErr).Message, new Win32Exception(nextErr));
              }
              break;
            }
          }
        } finally {
          FindVolumeClose(findHandle);
        }
      }
      return matches;
    }

    static List<string> FindMountedVolumesMatchingSerial(string pathHint, ulong expectedVolSerial, bool extended128) {
      bool ignoredUnresolved;
      Exception ignoredAccess;
      return FindMountedVolumesMatchingSerial(pathHint, expectedVolSerial, extended128, out ignoredUnresolved, out ignoredAccess);
    }

    static List<string> FindMountedVolumesMatchingSerial(string pathHint, uint expectedVolSerial) {
      return FindMountedVolumesMatchingSerial(pathHint, (ulong)expectedVolSerial, false);
    }

    static string TryGetFinalPathName(SafeFileHandle handle) {
      if (handle == null || handle.IsInvalid) return null;
      uint required = GetFinalPathNameByHandleW(handle, null, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
      if (required == 0 || required > 32768) return null;
      var buf = new StringBuilder((int)required + 1);
      uint written = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Capacity, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
      if (written == 0 || written >= (uint)buf.Capacity) return null;
      string raw = buf.ToString(0, (int)written);
      if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
        return @"\\" + raw.Substring(8);
      }
      if (raw.StartsWith(@"\\?\", StringComparison.Ordinal) &&
          raw.Length >= 6 && raw[5] == ':') {
        return raw.Substring(4);
      }
      return null;
    }

    // [Scheme A2] Positive NTFS OpenFileById self-probe: construct a SEPARATE
    // FILE_ID_DESCRIPTOR (dwSize = 24, SAME Type as parsed) using volHandle's
    // own complete live File-ID (never a hardcoded MFT record such as 0x5!),
    // open it with FILE_READ_ATTRIBUTES, and verify that the returned handle
    // round-trips volHandle's exact volume serial and complete File-ID.
    static bool TryVerifyNtfsVolumeSelfProbe(
        SafeFileHandle volHandle,
        string volumeLabel,
        ParsedFileIdentity parsed,
        ByHandleFileInformation volInfo,
        FILE_ID_INFO volIdInfo) {
      if (volHandle == null || volHandle.IsInvalid || parsed == null) return false;
      FILE_ID_DESCRIPTOR selfDesc;
      if (parsed.IsExtended128) {
        if (volIdInfo.FileId.IsZero()) return false;
        selfDesc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = ExtendedFileIdType,
          ExtendedFileId = volIdInfo.FileId,
        };
      } else {
        if (volInfo.FileIndexHigh == 0u && volInfo.FileIndexLow == 0u) return false;
        selfDesc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = FileIdType,
          FileId = ((long)volInfo.FileIndexHigh << 32) | (long)volInfo.FileIndexLow,
          Reserved = 0,
        };
      }
      using (SafeFileHandle probeHandle = OpenFileById(
        volHandle,
        ref selfDesc,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)) {
        if (probeHandle == null || probeHandle.IsInvalid) {
          return false;
        }
        if (parsed.IsExtended128) {
          FILE_ID_INFO probeIdInfo;
          if (!GetFileInformationByHandleEx(probeHandle, FileIdInfo, out probeIdInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
            return false;
          }
          return probeIdInfo.VolumeSerialNumber == volIdInfo.VolumeSerialNumber &&
                 probeIdInfo.FileId.Equals128(volIdInfo.FileId);
        }
        ByHandleFileInformation probeInfo;
        if (!GetFileInformationByHandle(probeHandle, out probeInfo)) {
          return false;
        }
        return probeInfo.VolumeSerialNumber == volInfo.VolumeSerialNumber &&
               probeInfo.FileIndexHigh == volInfo.FileIndexHigh &&
               probeInfo.FileIndexLow == volInfo.FileIndexLow;
      }
    }

    static bool TryOpenSingleVolumeByFileId(
        SafeFileHandle volHandle,
        string volumeLabel,
        ParsedFileIdentity parsed,
        string expectedFileId,
        uint desiredAccess,
        out SafeFileHandle pinnedHandle,
        ref bool sawMatchingVolume,
        ref bool confirmedDeletedOnMatchingVolume,
        ref bool sawGuardedNtfsDeleted,
        ref bool sawBlockedReparse,
        ref bool sawUnexpectedTarget,
        ref bool sawInconclusiveOpen,
        ref Exception lastTransientError) {
      pinnedHandle = null;
      string volFsName;
      try {
        volFsName = GetHandleFileSystemNameStrict(volHandle, volumeLabel);
      } catch (UnauthorizedAccessException e) {
        lastTransientError = e;
        return false;
      } catch (IOException e) {
        lastTransientError = e;
        return false;
      }
      bool isReFS = String.Equals(volFsName, "ReFS", StringComparison.OrdinalIgnoreCase);
      bool isNtfs = String.Equals(volFsName, "NTFS", StringComparison.OrdinalIgnoreCase);
      ByHandleFileInformation volInfo = new ByHandleFileInformation();
      FILE_ID_INFO volIdInfo = new FILE_ID_INFO();
      bool volHandleMatchesTarget = false;
      if (!parsed.IsExtended128) {
        // [Pi R13 #2] Legacy 64-bit FID: / FileIdType is strictly forbidden on ReFS
        // and restricted to confirmed "NTFS" volumes ONLY!
        if (isReFS) {
          throw new IOException("Legacy 64-bit File-ID (" + expectedFileId + ") is not permitted on ReFS volume " + volumeLabel + "; 128-bit FILE_ID_INFO / ExtendedFileIdType is required");
        }
        if (!isNtfs) {
          return false;
        }
        if (!GetFileInformationByHandle(volHandle, out volInfo)) {
          int volInfoErr = Marshal.GetLastWin32Error();
          lastTransientError = new IOException("Failed to inspect NTFS volume " + volumeLabel + " for OpenFileById: " + new Win32Exception(volInfoErr).Message, new Win32Exception(volInfoErr));
          return false;
        }
        if (volInfo.VolumeSerialNumber != parsed.LegacyVolumeSerial32) {
          return false;
        }
        volHandleMatchesTarget =
          volInfo.FileIndexHigh == parsed.LegacyFileIndexHigh &&
          volInfo.FileIndexLow == parsed.LegacyFileIndexLow;
      } else {
        if (!GetFileInformationByHandleEx(volHandle, FileIdInfo, out volIdInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
          int volInfoErr = Marshal.GetLastWin32Error();
          if (isReFS) {
            throw new IOException("Failed to read required 64-bit VolumeSerialNumber via FILE_ID_INFO on ReFS volume " + volumeLabel + ": " + new Win32Exception(volInfoErr).Message, new Win32Exception(volInfoErr));
          }
          lastTransientError = new IOException("Failed to inspect 64-bit VolumeSerialNumber on volume " + volumeLabel + " for OpenFileById: " + new Win32Exception(volInfoErr).Message, new Win32Exception(volInfoErr));
          return false;
        }
        if (volIdInfo.VolumeSerialNumber != parsed.VolumeSerial64) {
          return false;
        }
        volHandleMatchesTarget = volIdInfo.FileId.Equals128(parsed.ExtendedFileId);
      }
      sawMatchingVolume = true;
      FILE_ID_DESCRIPTOR desc;
      if (parsed.IsExtended128) {
        desc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = ExtendedFileIdType,
          ExtendedFileId = parsed.ExtendedFileId,
        };
      } else {
        desc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = FileIdType,
          FileId = ((long)parsed.LegacyFileIndexHigh << 32) | (long)parsed.LegacyFileIndexLow,
          Reserved = 0,
        };
      }
      SafeFileHandle candidate = OpenFileById(
        volHandle,
        ref desc,
        desiredAccess,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      if (candidate.IsInvalid) {
        int openErr = Marshal.GetLastWin32Error();
        candidate.Dispose();
        if (openErr == 2 || openErr == 3) {
          if (volHandleMatchesTarget) {
            sawInconclusiveOpen = true;
            return false;
          }
          confirmedDeletedOnMatchingVolume = true;
          return false;
        }
        if (openErr == 87) {
          // [Scheme A2] Empirically validated NTFS-only compatibility policy:
          // Windows Server 2025 NTFS returns ERROR_ACCESS_DENIED (5) for
          // delete-pending objects and ERROR_INVALID_PARAMETER (87) for deleted
          // objects when queried via OpenFileById. ReFS and non-NTFS volumes
          // remain strictly fail-closed (sawInconclusiveOpen = true), and on
          // confirmed NTFS we still require:
          // 1) volHandle itself is not the live target object (liveVolumeHintHandle guard),
          // 2) TryVerifyNtfsVolumeSelfProbe round-trips volHandle's own live File-ID
          //    with the same descriptor Type,
          // 3) when desiredAccess != FILE_READ_ATTRIBUTES, an attributes-only retry
          //    neither opens a live handle nor returns ERROR_ACCESS_DENIED (5) / I/O error,
          // 4) caller confirms distinctMatchingMountedVolumes == 1 across full
          //    mounted-volume enumeration with zero sticky inconclusive/reparse/error flags.
          if (!isNtfs) {
            sawInconclusiveOpen = true;
            return false;
          }
          if (volHandleMatchesTarget) {
            sawInconclusiveOpen = true;
            return false;
          }
          if (!TryVerifyNtfsVolumeSelfProbe(volHandle, volumeLabel, parsed, volInfo, volIdInfo)) {
            sawInconclusiveOpen = true;
            return false;
          }
          if (desiredAccess != FILE_READ_ATTRIBUTES) {
            using (SafeFileHandle attrProbe = OpenFileById(
              volHandle,
              ref desc,
              FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
              IntPtr.Zero,
              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)) {
              if (!attrProbe.IsInvalid) {
                sawInconclusiveOpen = true;
                return false;
              }
              int attrErr = Marshal.GetLastWin32Error();
              if (attrErr == 5)
                throw new UnauthorizedAccessException("Access denied probing renamed workspace attributes by File-ID (" + expectedFileId + ")");
              if (attrErr == 2 || attrErr == 3) {
                confirmedDeletedOnMatchingVolume = true;
                return false;
              }
              if (attrErr == 87) {
                sawGuardedNtfsDeleted = true;
                return false;
              }
              throw new IOException("Failed to probe renamed workspace attributes by File-ID (" + expectedFileId + "): " + new Win32Exception(attrErr).Message, new Win32Exception(attrErr));
            }
          }
          sawGuardedNtfsDeleted = true;
          return false;
        }
        if (openErr == 5)
          throw new UnauthorizedAccessException("Access denied opening renamed workspace by File-ID (" + expectedFileId + ")");
        throw new IOException("Failed to open renamed workspace by File-ID (" + expectedFileId + "): " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        string liveFileId;
        bool isReparse;
        bool gotId = TryGetHandleFileIdentity(candidate, expectedFileId, true, out liveFileId, out isReparse);
        // [Pi R13 #1] When OpenFileById succeeds on a handle bearing
        // FILE_ATTRIBUTE_REPARSE_POINT, an existing directory can acquire
        // reparse metadata while retaining its exact File-ID — it is NOT
        // deleted! NEVER classify a reparse handle returned by OpenFileById as
        // ConfirmedDeletedOnMatchingVolume; record BlockedReparse instead!
        if (isReparse) {
          candidate.Dispose();
          sawBlockedReparse = true;
          return false;
        }
        // [OC R12 #15 + DSH R15 #5] OpenFileById SUCCEEDED (an existing object
        // was opened!). If post-open TryGetHandleFileIdentity returns false
        // (e.g. ERROR_NOT_SUPPORTED) or an unexpected File-ID mismatch, NEVER
        // classify it as ConfirmedDeletedOnMatchingVolume — return
        // UnexpectedTarget so callers fail closed preserving journals & state!
        if (!gotId || String.IsNullOrEmpty(liveFileId) || !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
          candidate.Dispose();
          sawUnexpectedTarget = true;
          return false;
        }
        pinnedHandle = candidate;
        return true;
      } catch {
        candidate.Dispose();
        throw;
      }
    }

    // [Pi R11 #5 + Pi R12 #2 + Pi R13 #1 + Pi R13 #2 + OC R12 #15 + DSH R15 #5 + Scheme A]
    // Open the exact original NTFS or ReFS directory by persisted File-ID
    // ("FID128:<16-hex-vol>:<32-hex-id>" via ExtendedFileIdType=2, or legacy
    // confirmed-NTFS "FID:vol:hi:lo" via FileIdType=0) across same-volume
    // renames AND drive-letter reassignments (V:\ -> W:\) using
    // liveVolumeHintHandle (when available) and full FindMountedVolumesMatchingSerial
    // enumeration + OpenFileById.
    // Returns 5-state ByIdOpenStatus:
    // - Found: pinned non-reparse handle verified === expectedFileId
    // - ConfirmedDeletedOnMatchingVolume: unique matching mounted volume
    //   (distinctMatchingMountedVolumes == 1 across full volume enumeration)
    //   confirmed deletion via ERROR_FILE_NOT_FOUND (2), ERROR_PATH_NOT_FOUND (3),
    //   or guarded NTFS-only ERROR_INVALID_PARAMETER (87) after passing the
    //   liveVolumeHintHandle guard, positive OpenFileById self-probe, and
    //   attributes-only retry with zero sticky inconclusive/reparse/error flags
    // - BlockedReparse: OpenFileById returned a handle bearing FILE_ATTRIBUTE_REPARSE_POINT
    //   (directory is NOT deleted; callers MUST fail closed preserving state & .acl journals!)
    // - UnexpectedTarget: OpenFileById succeeded but post-open identity verification
    //   was inconclusive (gotId == false / ERROR_NOT_SUPPORTED) or mismatched
    //   (callers MUST fail closed preserving state & .acl journals!)
    // - VolumeUnavailable: matching volume is offline/dismounted, non-unique across
    //   mounted volumes (distinctMatchingMountedVolumes != 1), ReFS/non-NTFS returned
    //   error 87, or OpenFileById self-probe/attributes-probe was inconclusive
    //   (callers MUST fail closed preserving state files / .acl journals without deleting!)
    // Propagates ERROR_ACCESS_DENIED (5) and transient IOException fail-closed!
    static bool TryOpenPinnedHandleByNtfsFileId(
        string pathHint,
        string expectedFileId,
        uint desiredAccess,
        out SafeFileHandle pinnedHandle,
        out ByIdOpenStatus status,
        SafeFileHandle liveVolumeHintHandle = null) {
      pinnedHandle = null;
      status = ByIdOpenStatus.VolumeUnavailable;
      ParsedFileIdentity parsed;
      if (!TryParseFileIdentity(expectedFileId, out parsed)) {
        return false;
      }
      SafeFileHandle foundHandle = null;
      bool sawMatchingVolume = false;
      bool confirmedDeletedOnMatchingVolume = false;
      bool sawGuardedNtfsDeleted = false;
      bool sawBlockedReparse = false;
      bool sawUnexpectedTarget = false;
      bool sawInconclusiveOpen = false;
      Exception accessDeniedError = null;
      Exception lastTransientError = null;
      try {
        if (liveVolumeHintHandle != null && !liveVolumeHintHandle.IsInvalid) {
          SafeFileHandle hintCandidate = null;
          try {
            if (TryOpenSingleVolumeByFileId(
                liveVolumeHintHandle,
                !String.IsNullOrEmpty(pathHint) ? pathHint : "<pinned-volume-handle>",
                parsed,
                expectedFileId,
                desiredAccess,
                out hintCandidate,
                ref sawMatchingVolume,
                ref confirmedDeletedOnMatchingVolume,
                ref sawGuardedNtfsDeleted,
                ref sawBlockedReparse,
                ref sawUnexpectedTarget,
                ref sawInconclusiveOpen,
                ref lastTransientError)) {
              foundHandle = hintCandidate;
              hintCandidate = null;
            }
          } catch (UnauthorizedAccessException e) {
            if (hintCandidate != null) hintCandidate.Dispose();
            if (accessDeniedError == null) accessDeniedError = e;
          } catch (IOException e) {
            if (hintCandidate != null) hintCandidate.Dispose();
            if (lastTransientError == null) lastTransientError = e;
          }
        }
        bool sawUnresolvedCandidateVolume;
        Exception enumAccessError;
        List<string> matchingVolumes = FindMountedVolumesMatchingSerial(
          pathHint,
          parsed.IsExtended128 ? parsed.VolumeSerial64 : (ulong)parsed.LegacyVolumeSerial32,
          parsed.IsExtended128,
          out sawUnresolvedCandidateVolume,
          out enumAccessError);
        if (enumAccessError != null && accessDeniedError == null) {
          accessDeniedError = enumAccessError;
        }
        int distinctMatchingMountedVolumes = matchingVolumes.Count;
        for (int v = 0; v < matchingVolumes.Count; ++v) {
          string volumeRoot = matchingVolumes[v];
          using (SafeFileHandle volHandle = CreateFileW(
            volumeRoot,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            IntPtr.Zero)) {
            if (volHandle.IsInvalid) {
              int volErr = Marshal.GetLastWin32Error();
              if (IsDefinitivePathAbsenceWin32Error(volErr) || volErr == 21) {
                sawInconclusiveOpen = true;
                continue;
              }
              if (volErr == 5) {
                if (accessDeniedError == null) {
                  accessDeniedError = new UnauthorizedAccessException("Access denied opening volume root " + volumeRoot + " for OpenFileById");
                }
                continue;
              }
              if (lastTransientError == null) {
                lastTransientError = new IOException("Failed to open volume root " + volumeRoot + " for OpenFileById: " + new Win32Exception(volErr).Message, new Win32Exception(volErr));
              }
              continue;
            }
            bool matchedThisVolume = false;
            SafeFileHandle volCandidate = null;
            try {
              if (TryOpenSingleVolumeByFileId(
                  volHandle,
                  volumeRoot,
                  parsed,
                  expectedFileId,
                  desiredAccess,
                  out volCandidate,
                  ref matchedThisVolume,
                  ref confirmedDeletedOnMatchingVolume,
                  ref sawGuardedNtfsDeleted,
                  ref sawBlockedReparse,
                  ref sawUnexpectedTarget,
                  ref sawInconclusiveOpen,
                  ref lastTransientError)) {
                sawMatchingVolume = true;
                if (foundHandle == null) {
                  foundHandle = volCandidate;
                  volCandidate = null;
                } else {
                  volCandidate.Dispose();
                  volCandidate = null;
                }
                continue;
              }
            } catch (UnauthorizedAccessException e) {
              if (volCandidate != null) volCandidate.Dispose();
              if (accessDeniedError == null) accessDeniedError = e;
              continue;
            } catch (IOException e) {
              if (volCandidate != null) volCandidate.Dispose();
              if (lastTransientError == null) lastTransientError = e;
              continue;
            }
            if (matchedThisVolume) {
              sawMatchingVolume = true;
            } else if (lastTransientError == null && accessDeniedError == null) {
              sawInconclusiveOpen = true;
            }
          }
        }
        // Strict 7-step adjudication after completing full mounted-volume enumeration:
        // 1) BlockedReparse
        if (sawBlockedReparse) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          status = ByIdOpenStatus.BlockedReparse;
          return false;
        }
        // 2) UnexpectedTarget
        if (sawUnexpectedTarget) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          status = ByIdOpenStatus.UnexpectedTarget;
          return false;
        }
        // 3) Access denied (UnauthorizedAccessException)
        if (accessDeniedError != null) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          throw accessDeniedError;
        }
        if (lastTransientError is UnauthorizedAccessException) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          throw lastTransientError;
        }
        // 4) Inconclusive open / unresolved candidate volume / transient I/O error
        if (sawInconclusiveOpen || sawUnresolvedCandidateVolume || lastTransientError != null) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          status = ByIdOpenStatus.VolumeUnavailable;
          return false;
        }
        // 5) Unique verified live handle Found
        if (foundHandle != null && sawMatchingVolume && distinctMatchingMountedVolumes == 1) {
          pinnedHandle = foundHandle;
          foundHandle = null;
          status = ByIdOpenStatus.Found;
          return true;
        }
        // 6) Unique verified deletion (2/3 or guarded NTFS-only 87)
        if ((confirmedDeletedOnMatchingVolume || sawGuardedNtfsDeleted) &&
            sawMatchingVolume &&
            distinctMatchingMountedVolumes == 1) {
          if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
          status = ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume;
          return false;
        }
        // 7) Fail-closed VolumeUnavailable (duplicate matching volumes, zero volumes, etc.)
        if (foundHandle != null) { foundHandle.Dispose(); foundHandle = null; }
        status = ByIdOpenStatus.VolumeUnavailable;
        return false;
      } finally {
        if (foundHandle != null) {
          foundHandle.Dispose();
        }
      }
    }

    // [OC R11 #4 + Pi R12 #2 + Pi R12 #4 + Pi R13 #1/#2/#4] Resolve ONE pinned
    // non-reparse handle to the exact NTFS/ReFS directory identified by
    // expectedFileId. Tries direct CreateFileW(pathHint) first when pathHint is
    // non-empty; on absence (2/3/123), File-ID mismatch, reparse point/junction
    // at old path, or access-denied (5), falls back to
    // TryOpenPinnedHandleByNtfsFileId so renamed directories (and
    // unreadable-replacement / junction-at-OldName scenarios) resolve cleanly!
    static bool TryResolvePinnedWorkspaceHandle(
        string pathHint,
        string expectedFileId,
        uint desiredAccess,
        out SafeFileHandle pinnedHandle,
        out ByIdOpenStatus status) {
      pinnedHandle = null;
      status = ByIdOpenStatus.VolumeUnavailable;
      if (String.IsNullOrEmpty(expectedFileId)) return false;
      Exception directOpenError = null;
      if (!String.IsNullOrEmpty(pathHint)) {
        SafeFileHandle direct = CreateFileW(
          pathHint,
          desiredAccess,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (direct.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          direct.Dispose();
          if (!IsDefinitivePathAbsenceWin32Error(openErr)) {
            if (openErr == 5)
              directOpenError = new UnauthorizedAccessException("Access denied opening workspace handle on " + pathHint);
            else
              directOpenError = new IOException("Failed to open pinned workspace handle on " + pathHint + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        } else {
          try {
            string liveFileId;
            bool isReparse;
            bool gotFileId = TryGetHandleFileIdentity(direct, expectedFileId, true, out liveFileId, out isReparse);
            if (isReparse) {
              direct.Dispose();
            } else if (gotFileId && !String.IsNullOrEmpty(liveFileId) && String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
              pinnedHandle = direct;
              status = ByIdOpenStatus.Found;
              return true;
            } else {
              direct.Dispose();
            }
          } catch (UnauthorizedAccessException e) {
            direct.Dispose();
            directOpenError = e;
          } catch (IOException e) {
            direct.Dispose();
            directOpenError = e;
          } catch {
            direct.Dispose();
            throw;
          }
        }
      }
      if (TryOpenPinnedHandleByNtfsFileId(pathHint, expectedFileId, desiredAccess, out pinnedHandle, out status)) {
        return true;
      }
      if ((status == ByIdOpenStatus.VolumeUnavailable || status == ByIdOpenStatus.UnexpectedTarget) && directOpenError != null) {
        throw directOpenError;
      }
      return false;
    }

    static SecurityIdentifier GetHandleOwnerSid(SafeFileHandle handle, string pathHint) {
      IntPtr ownerPtr, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out group, out dacl, out sacl, out sd);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting owner SID on pinned handle for " + pathHint);
      if (err != 0)
        throw new IOException("Failed to inspect owner SID on pinned handle for " + pathHint + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Pinned handle has no valid owner SID for " + pathHint);
        return new SecurityIdentifier(ownerPtr);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void RestoreMandatoryLabel(string path, string originalSddl) {
      RestoreMandatoryLabel(path, originalSddl, null, null);
    }

    static void RestoreMandatoryLabelOnHandle(SafeFileHandle handle, string pathHint, string originalSddl) {
      // [OC R13 #12 + Pi R17 #4 & #5] Pinned-handle live-label idempotency guard:
      // Read the workspace directory's CURRENT live Mandatory Integrity Label
      // SDDL directly from this EXACT SAME pinned handle BEFORE SetSecurityInfo!
      // ONLY call SetSecurityInfo if the live label STILL matches the exact
      // non-inherited inheritable Low label applied by SetLowIntegrityLabel
      // (S:(ML;OICI;NW;;;LW) — BOTH OI & CI flags, NW/0x1 rights, LW/S-1-16-4096
      // trustee) AND originalSddl is NOT already that exact launcher-applied Low
      // label! That guarantees:
      // - An originally non-inheritable S:(ML;;NW;;;LW) workspace IS restored
      //   back to S:(ML;;NW;;;LW) after provisioning applied S:(ML;OICI;NW;;;LW)!
      // - If the live label was already restored OR changed by an administrator
      //   (e.g. Medium -> High OR S:(ML;OICI;NW;;;LW) -> S:(ML;;NW;;;LW)),
      //   cleanup returns cleanly without overwriting the administrator's label!
      string liveLabelSddl = ReadMandatoryLabelSddlFromHandle(handle, pathHint);
      if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl) || IsLauncherAppliedLowIntegrityLabelSddl(originalSddl)) {
        return;
      }
      if (String.IsNullOrEmpty(originalSddl) || originalSddl == "S:") {
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied clearing temporary Low Integrity mandatory label on workspace: " + pathHint);
        if (err != 0)
          throw new IOException("Failed to clear temporary Low Integrity mandatory label on workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        return;
      }
      IntPtr sd; uint sdSize;
      Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(originalSddl, SDDL_REVISION_1, out sd, out sdSize));
      try {
        bool present, defaulted; IntPtr sacl;
        Check(GetSecurityDescriptorSacl(sd, out present, out sacl, out defaulted));
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, present ? sacl : IntPtr.Zero);
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied restoring workspace mandatory label: " + pathHint);
        if (err != 0)
          throw new IOException("Failed to restore workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // [DSH R11 #5 + DSH R12 #3 + Pi R10 #9 + Pi R11 #5 + Pi R12 #2 + Pi R12 #4 + Pi R13 #1/#2/#4 + OC R13 #12]
    // Open ONE pinned handle (READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT), verify
    // non-reparse AND strictly require a non-empty expectedFileId matching live
    // File-ID BEFORE checking live Mandatory Integrity Label == Low and invoking
    // SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, ...).
    // If path (e.g. pre-rename OldName) is missing (2/3/123), replaced by a
    // different object, replaced by a junction/reparse point, or replaced by an
    // unreadable directory returning ERROR_ACCESS_DENIED (5), fall back directly
    // to Win32 OpenFileById via TryOpenPinnedHandleByNtfsFileId (using
    // liveVolumeHintHandle when available, or full 64-bit volume-serial
    // enumeration across drive-letter reassignments). Returns cleanly ONLY on
    // ConfirmedDeletedOnMatchingVolume; throws fail-closed on BlockedReparse,
    // VolumeUnavailable, or transient access/I/O errors BEFORE any state-file deletion!
    static void RestoreMandatoryLabel(string path, string originalSddl, string expectedFileId, SafeFileHandle liveVolumeHintHandle = null) {
      if (String.IsNullOrEmpty(expectedFileId)) return;
      SafeFileHandle handle = null;
      bool matchedByPath = false;
      Exception directOpenError = null;
      if (!String.IsNullOrEmpty(path)) {
        handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          handle.Dispose();
          handle = null;
          if (!IsDefinitivePathAbsenceWin32Error(openErr)) {
            if (openErr == 5)
              directOpenError = new UnauthorizedAccessException("Access denied opening workspace for mandatory label restoration: " + path);
            else
              directOpenError = new IOException("Failed to open pinned handle for mandatory label restoration on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        } else {
          try {
            string liveFileId;
            bool isReparse;
            bool gotFileId = TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse);
            if (isReparse || !gotFileId || String.IsNullOrEmpty(liveFileId) || !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
              handle.Dispose();
              handle = null;
            } else {
              matchedByPath = true;
            }
          } catch (UnauthorizedAccessException e) {
            if (handle != null) { handle.Dispose(); handle = null; }
            directOpenError = e;
          } catch (IOException e) {
            if (handle != null) { handle.Dispose(); handle = null; }
            directOpenError = e;
          } catch {
            if (handle != null) handle.Dispose();
            throw;
          }
        }
      }
      if (!matchedByPath) {
        SafeFileHandle byIdHandle;
        ByIdOpenStatus byIdStatus;
        if (TryOpenPinnedHandleByNtfsFileId(
            path, expectedFileId, READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
            out byIdHandle, out byIdStatus, liveVolumeHintHandle)) {
          handle = byIdHandle;
        } else if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
          return;
        } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
          throw new IOException("Reparse point in sandbox grant restoring workspace mandatory label for File-ID " + expectedFileId + " on " + path);
        } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
          throw new IOException("Inconclusive or mismatched File-ID target restoring workspace mandatory label for File-ID " + expectedFileId + " on " + path);
        } else {
          if (directOpenError != null) throw directOpenError;
          throw new IOException("Target NTFS volume unavailable restoring workspace mandatory label for File-ID " + expectedFileId + " on " + path);
        }
      }
      using (handle) {
        RestoreMandatoryLabelOnHandle(handle, path, originalSddl);
      }
    }

    static string PreserveExactFullPath(string path) {
      string full = Path.GetFullPath(path);
      string root = Path.GetPathRoot(full);
      if (!String.IsNullOrEmpty(root) && full.Length > root.Length) {
        full = full.TrimEnd('\\', '/');
      }
      return full;
    }

    static string CanonicalTargetPath(string path) {
      return PreserveExactFullPath(path).ToUpperInvariant();
    }

    static string FormatNtfsFileIdentity(ByHandleFileInformation info) {
      if (info.FileIndexHigh == 0u && info.FileIndexLow == 0u)
        return null;
      string volSerial = info.VolumeSerialNumber.ToString("x8", CultureInfo.InvariantCulture);
      string fileIndexHigh = info.FileIndexHigh.ToString("x8", CultureInfo.InvariantCulture);
      string fileIndexLow = info.FileIndexLow.ToString("x8", CultureInfo.InvariantCulture);
      return "FID:" + volSerial + ":" + fileIndexHigh + ":" + fileIndexLow;
    }

    // [Pi R7 P1 #8 + Pi R13 #2 + OC R13 #10] Derive File Identity via pinned handle
    // (canonical 64-bit NTFS FRN "FID:<vol32>:<hi>:<lo>" on confirmed NTFS,
    // strictly 128-bit FILE_ID_INFO "FID128:<16-hex-vol>:<32-hex-id>" on ReFS) so
    // case-sensitive sibling directories (Jobs vs jobs) NEVER collide while
    // case-insensitive spellings (C:\Data\Work vs c:\data\work) ALWAYS share
    // ONE holder record & mutex.
    static bool TryGetNtfsFileIdentity(string path, out string identity) {
      identity = null;
      if (String.IsNullOrEmpty(path)) return false;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) return false;
        bool isReparse;
        bool gotId = TryGetHandleFileIdentity(handle, null, false, out identity, out isReparse);
        if (isReparse)
          throw new IOException("Reparse point in sandbox target: " + path);
        return gotId && !String.IsNullOrEmpty(identity);
      }
    }

    static bool IsDefinitivePathAbsenceWin32Error(int win32Error) {
      return win32Error == 2 ||   // ERROR_FILE_NOT_FOUND
             win32Error == 3 ||   // ERROR_PATH_NOT_FOUND
             win32Error == 123;   // ERROR_INVALID_NAME
    }

    // [Pi R10 #9 + Pi R13 #2] Query live NTFS/ReFS File Identity while
    // distinguishing definitive target absence (ERROR_FILE_NOT_FOUND = 2,
    // ERROR_PATH_NOT_FOUND = 3, ERROR_INVALID_NAME = 123) from transient Win32
    // access/I/O failures (ERROR_ACCESS_DENIED = 5, ERROR_SHARING_VIOLATION = 32,
    // ERROR_IO_DEVICE, etc.) and requiring 128-bit FILE_ID_INFO on ReFS.
    // Returns false ONLY on definitive absence (or non-NTFS/non-ReFS volume);
    // propagates UnauthorizedAccessException / IOException on transient errors so
    // last-holder release and orphan sweep NEVER destroy a label-recovery record!
    static bool TryGetNtfsFileIdentityStrict(string path, out string identity) {
      bool targetExists;
      return TryGetNtfsFileIdentityStrict(path, null, out identity, out targetExists);
    }

    static bool TryGetNtfsFileIdentityStrict(string path, string expectedFileId, out string identity) {
      bool targetExists;
      return TryGetNtfsFileIdentityStrict(path, expectedFileId, out identity, out targetExists);
    }

    // [OC R12 #17] Distinguish genuine target absence (ERROR_FILE_NOT_FOUND = 2,
    // ERROR_PATH_NOT_FOUND = 3, ERROR_INVALID_NAME = 123 -> targetExists == false)
    // from an existing object whose File-ID capture failed (targetExists == true,
    // return false) so Provision fails closed instead of recording "" for an
    // existing secondary target!
    static bool TryGetNtfsFileIdentityStrict(string path, string expectedFileId, out string identity, out bool targetExists) {
      identity = null;
      targetExists = false;
      if (String.IsNullOrEmpty(path)) return false;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitivePathAbsenceWin32Error(openErr)) return false;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting NTFS File-ID on " + path);
          throw new IOException("Transient failure inspecting NTFS File-ID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        targetExists = true;
        bool isReparse;
        bool gotId = TryGetHandleFileIdentity(handle, expectedFileId, true, out identity, out isReparse, path);
        if (isReparse)
          throw new IOException("Reparse point in sandbox target: " + path);
        return gotId && !String.IsNullOrEmpty(identity);
      }
    }

    // [OC R12 #14 + OC R13 #10 + OC R13 #11] Read BOTH canonical primary File-ID
    // (64-bit NTFS FRN "FID:<vol32>:<hi>:<lo>" on confirmed NTFS, or 128-bit
    // "FID128:..." on ReFS / when expectedFileId is "FID128:...") AND the
    // confirmed-NTFS upgrade peer File-ID ("FID128:..." alongside "FID:...", or
    // vice versa — strictly NULL on ReFS!) from ONE single pinned handle.
    // Fails closed via GetHandleFileSystemNameStrict on ANY GetVolumeInformationByHandleW
    // error (including Win32 errors 2, 3, 123, 5, or empty filesystem name!).
    static bool TryGetNtfsFileIdentities(string path, string expectedFileId, bool strictErrors, out string primaryFileId, out string peerNtfsFileId) {
      primaryFileId = null;
      peerNtfsFileId = null;
      if (String.IsNullOrEmpty(path)) return false;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          if (strictErrors) {
            int openErr = Marshal.GetLastWin32Error();
            if (IsDefinitivePathAbsenceWin32Error(openErr)) return false;
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied inspecting NTFS File-ID on " + path);
            throw new IOException("Transient failure inspecting NTFS File-ID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          return false;
        }
        bool isReparse;
        bool gotId = TryGetHandleFileIdentity(handle, expectedFileId, strictErrors, out primaryFileId, out isReparse, path);
        if (isReparse)
          throw new IOException("Reparse point in sandbox target: " + path);
        if (!gotId || String.IsNullOrEmpty(primaryFileId)) return false;
        string peerId;
        if (TryGetHandleNtfsUpgradePeerFileId(handle, primaryFileId, strictErrors, out peerId, path)) {
          peerNtfsFileId = peerId;
        }
        return true;
      }
    }

    // [DSH R12 #3 + Pi R10 #9 + Pi R13 #2] Fail closed whenever expectedFileId
    // is missing/empty (e.g. legacy .acl journals lacking File-ID) so recreated
    // replacement directories are NEVER relabeled. When expectedFileId IS
    // non-empty, use TryGetNtfsFileIdentityStrict(path, expectedFileId, ...) so
    // definitive absence (2/3/123) or File-ID mismatch (or legacy FID: on ReFS)
    // returns false while transient access/I/O errors propagate as
    // UnauthorizedAccessException / IOException BEFORE any File.Delete(...)!
    static bool VerifyLiveNtfsFileIdentity(string path, string expectedFileId) {
      if (String.IsNullOrEmpty(path) || String.IsNullOrEmpty(expectedFileId)) return false;
      string liveFileId;
      if (!TryGetNtfsFileIdentityStrict(path, expectedFileId, out liveFileId)) return false;
      return !String.IsNullOrEmpty(liveFileId) &&
        String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal);
    }

    // [OC R11 #3 + Pi R13 #2] Derive the primary File-ID state/mutex hash directly
    // from an already-verified File-ID ("FID128:<16-hex-vol>:<32-hex-id>",
    // "FID:vol:hi:lo", or raw "vol:hi:lo") without re-querying the filesystem or
    // silently falling back to a pathname hash!
    static string ComputeStateHashFromFileId(string fileId) {
      if (String.IsNullOrEmpty(fileId))
        throw new ArgumentException("NTFS File-ID is required to compute File-ID state hash", "fileId");
      if (fileId.StartsWith("FID128:", StringComparison.Ordinal)) {
        return Sha256Hex(fileId);
      }
      return fileId.StartsWith("FID:", StringComparison.Ordinal)
        ? Sha256Hex(fileId)
        : Sha256Hex("FID:" + fileId);
    }

    static string ComputeFallbackPathHash(string path) {
      return Sha256Hex(CanonicalTargetPath(path));
    }

    static string ComputePathStateHash(string path) {
      string fileIdentity;
      if (TryGetNtfsFileIdentity(path, out fileIdentity)) {
        return ComputeStateHashFromFileId(fileIdentity);
      }
      return Sha256Hex(CanonicalTargetPath(path));
    }

    static bool MatchesOrphanStateHash(string expectedHash, string livePrimaryHash, string liveFallbackHash, string stateFileId, string peerNtfsHash = null) {
      if (String.IsNullOrEmpty(expectedHash)) return false;
      if (!String.IsNullOrEmpty(livePrimaryHash) &&
          String.Equals(livePrimaryHash, expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      if (!String.IsNullOrEmpty(peerNtfsHash) &&
          String.Equals(peerNtfsHash, expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      if (!String.IsNullOrEmpty(liveFallbackHash) &&
          String.Equals(liveFallbackHash, expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      if (!String.IsNullOrEmpty(stateFileId) &&
          String.Equals(ComputeStateHashFromFileId(stateFileId), expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return false;
    }

    static bool MatchesTargetStateHash(string targetPath, string stateFileId, string expectedHash) {
      if (String.IsNullOrEmpty(expectedHash)) return false;
      string liveFileId = null;
      string peerNtfsFileId = null;
      bool gotIds = !String.IsNullOrEmpty(targetPath) &&
        TryGetNtfsFileIdentities(targetPath, stateFileId, true, out liveFileId, out peerNtfsFileId);
      string livePrimaryHash = (gotIds && !String.IsNullOrEmpty(liveFileId))
        ? ComputeStateHashFromFileId(liveFileId) : null;
      string livePeerNtfsHash = (gotIds && !String.IsNullOrEmpty(peerNtfsFileId))
        ? ComputeStateHashFromFileId(peerNtfsFileId) : null;
      string liveFallbackHash = !String.IsNullOrEmpty(targetPath) ? ComputeFallbackPathHash(targetPath) : null;
      return MatchesOrphanStateHash(expectedHash, livePrimaryHash, liveFallbackHash, stateFileId, livePeerNtfsHash);
    }

    // [OC R10 #12 + Pi R11 #4 + Pi R13 #2] When a loaded record carries a non-empty
    // recordedFileId and targetPath's live File-ID matches recordedFileId, that
    // IS the exact same NTFS/ReFS directory even after a rename where
    // recordedPath disappeared! Uses TryGetNtfsFileIdentityStrict (ZERO
    // Directory.Exists / File.Exists) so transient access/I/O errors PROPAGATE
    // fail-closed instead of returning false and hiding live legacy holders!
    static bool SameTargetFileOrPath(string recordedPath, string targetPath, string expectedHash, string recordedFileId = null) {
      string targetFid;
      bool haveTarget = !String.IsNullOrEmpty(recordedFileId)
        ? TryGetNtfsFileIdentityStrict(targetPath, recordedFileId, out targetFid)
        : TryGetNtfsFileIdentityStrict(targetPath, out targetFid);
      if (haveTarget && !String.IsNullOrEmpty(targetFid) && !String.IsNullOrEmpty(recordedFileId)) {
        return String.Equals(recordedFileId, targetFid, StringComparison.Ordinal);
      }
      if (String.IsNullOrEmpty(recordedPath)) return false;
      string recordedFid;
      bool haveRecorded = TryGetNtfsFileIdentityStrict(recordedPath, out recordedFid);
      if (haveRecorded && haveTarget) {
        return String.Equals(recordedFid, targetFid, StringComparison.Ordinal);
      }
      if (haveTarget && !haveRecorded) {
        bool recordedAbsent = false;
        try {
          File.GetAttributes(recordedPath);
        } catch (FileNotFoundException) {
          recordedAbsent = true;
        } catch (DirectoryNotFoundException) {
          recordedAbsent = true;
        }
        if (recordedAbsent) {
          return false;
        }
      }
      if (haveRecorded && !String.IsNullOrEmpty(expectedHash)) {
        return String.Equals(ComputeStateHashFromFileId(recordedFid), expectedHash, StringComparison.OrdinalIgnoreCase);
      }
      return String.Equals(PreserveExactFullPath(recordedPath), PreserveExactFullPath(targetPath), StringComparison.OrdinalIgnoreCase);
    }

    static bool IsSameOrDescendant(string parent, string child) {
      string p = CanonicalTargetPath(parent);
      string c = CanonicalTargetPath(child);
      if (c == p) return true;
      string prefix = p.EndsWith("\\", StringComparison.Ordinal) ? p : p + "\\";
      return c.StartsWith(prefix, StringComparison.Ordinal);
    }

    static void EnsureDirNotReparse(string path) {
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new UntrustedGrantsDirectoryException("Reparse point in shared sandbox state directory: " + path);
    }

    static SecurityIdentifier GetOwnerSid(string path) {
      if (String.IsNullOrEmpty(path))
        throw new FileNotFoundException("Target path missing for owner inspection");
      FileAttributes attrs = File.GetAttributes(path);
      if ((attrs & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox target: " + path);
      IntPtr ownerPtr, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out group, out dacl, out sacl, out sd);
      if (err == 2 || err == 123)
        throw new FileNotFoundException("Target path missing for owner inspection: " + path, path);
      if (err == 3)
        throw new DirectoryNotFoundException("Target directory missing for owner inspection: " + path);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting owner SID on " + path);
      if (err != 0)
        throw new IOException("Failed to inspect owner SID on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Target path has no valid owner SID: " + path);
        return new SecurityIdentifier(ownerPtr);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static SecurityIdentifier GetPathOwnerSid(string path) {
      return GetOwnerSid(path);
    }

    static SecurityIdentifier TryGetOwnerSidOrNullIfAbsent(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      try {
        return GetOwnerSid(path);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static bool IsSidInList(SecurityIdentifier candidate, List<SecurityIdentifier> sids) {
      if (candidate == null || sids == null) return false;
      for (int i = 0; i < sids.Count; ++i) {
        if (sids[i] != null && candidate.Equals(sids[i])) return true;
      }
      return false;
    }

    // [OC R11 #10 + Pi R13 #3 + DSH R14 #8] Distinguish ERROR_NONE_MAPPED (1332)
    // from transient Win32/LSA/RPC errors (e.g. ERROR_ACCESS_DENIED = 5,
    // RPC_S_SERVER_UNAVAILABLE = 1722, ERROR_TRUSTED_RELATIONSHIP_FAILURE = 1789,
    // etc.). Because Microsoft documents LookupAccountSidW also returns
    // ERROR_NONE_MAPPED on domain/network timeouts, callers building state-file
    // DACLs (propagateTransientErrors == true) fail closed with IOException on
    // BOTH transient Win32 errors AND ERROR_NONE_MAPPED for domain/local account
    // SIDs (S-1-5-21-* / S-1-12-1-*, excluding well-known/logon/service/AppContainer
    // SIDs), while callers validating incoming untrusted state files
    // (propagateTransientErrors == false) conservatively return false!
    static bool TryLookupSidNameUse(IntPtr sidPtr, out int sidUse, out int win32Error) {
      sidUse = 0;
      win32Error = 0;
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      uint nameLen = 0;
      uint domainLen = 0;
      int use;
      if (LookupAccountSidW(null, sidPtr, null, ref nameLen, null, ref domainLen, out use)) {
        sidUse = use;
        return true;
      }
      int err = Marshal.GetLastWin32Error();
      if (err == ERROR_NONE_MAPPED) {
        win32Error = err;
        return false;
      }
      if (err != ERROR_INSUFFICIENT_BUFFER) {
        win32Error = err != 0 ? err : 1;
        return false;
      }
      if (nameLen == 0 || nameLen > 4096 || domainLen > 4096) {
        win32Error = ERROR_INSUFFICIENT_BUFFER;
        return false;
      }
      var nameBuf = new StringBuilder((int)nameLen);
      var domainBuf = new StringBuilder(domainLen > 0 ? (int)domainLen : 1);
      if (!LookupAccountSidW(null, sidPtr, nameBuf, ref nameLen, domainBuf, ref domainLen, out use)) {
        int err2 = Marshal.GetLastWin32Error();
        win32Error = err2 != 0 ? err2 : 1;
        return false;
      }
      sidUse = use;
      return true;
    }

    static bool TryLookupSidNameUse(IntPtr sidPtr, out int sidUse) {
      int win32Error;
      if (TryLookupSidNameUse(sidPtr, out sidUse, out win32Error)) return true;
      if (win32Error == 0 || win32Error == ERROR_NONE_MAPPED) return false;
      throw new IOException(
        "Transient LookupAccountSidW failure classifying SID: " + new Win32Exception(win32Error).Message,
        new Win32Exception(win32Error));
    }

    // [DSH R14 #8] Identify domain/local account SIDs (S-1-5-21-* and Azure AD
    // S-1-12-1-*) while explicitly excluding well-known, logon session (S-1-5-5-*),
    // builtin (S-1-5-32-*), service (S-1-5-80-*/82/83/90/96), and AppContainer/
    // capability (S-1-15-*) SIDs.
    static bool IsDomainOrLocalAccountSid(SecurityIdentifier sid) {
      if (sid == null) return false;
      if (IsBroadUntrustedPrincipal(sid) || IsAdminOrSystemSid(sid)) return false;
      string val = sid.Value;
      if (String.IsNullOrEmpty(val)) return false;
      if (val.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-5-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-32-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-80-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-82-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-83-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-90-", StringComparison.OrdinalIgnoreCase)) return false;
      if (val.StartsWith("S-1-5-96-", StringComparison.OrdinalIgnoreCase)) return false;
      return val.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
             val.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsKnownActiveSandboxSid(SecurityIdentifier sid, List<SecurityIdentifier> knownActiveSandboxSids) {
      if (sid == null || knownActiveSandboxSids == null || knownActiveSandboxSids.Count == 0) return false;
      if (IsBroadUntrustedPrincipal(sid) || IsAdminOrSystemSid(sid)) return false;
      return IsSidInList(sid, knownActiveSandboxSids);
    }

    static bool IsIndividualUserSidPtr(IntPtr sidPtr, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      var sid = new SecurityIdentifier(sidPtr);
      if (IsBroadUntrustedPrincipal(sid) || IsAdminOrSystemSid(sid)) return false;
      if (sid.Value.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) return false;
      int sidUse;
      int win32Error;
      if (TryLookupSidNameUse(sidPtr, out sidUse, out win32Error)) {
        return sidUse == SID_NAME_USE_USER;
      }
      if (propagateTransientErrors) {
        if (win32Error == ERROR_NONE_MAPPED) {
          // [OC R12 #16] Cleanly skip verified active UnitFlow synthetic
          // restricted-token sandbox SIDs (from trusted shared-state holders
          // and active own .acl journals) when LookupAccountSidW returns
          // ERROR_NONE_MAPPED (1332), while STILL failing closed on ANY
          // unknown S-1-5-21-* / S-1-12-1-* account SID returning 1332!
          if (IsKnownActiveSandboxSid(sid, knownActiveSandboxSids)) {
            return false;
          }
          if (IsDomainOrLocalAccountSid(sid)) {
            throw new IOException(
              "LookupAccountSidW returned ERROR_NONE_MAPPED (1332) classifying account SID " + sid.Value +
              " during state-file ACL construction; failing closed to prevent omitting authorized users on domain/network timeout",
              new Win32Exception(ERROR_NONE_MAPPED));
          }
          return false;
        }
        if (win32Error != 0) {
          throw new IOException(
            "Transient LookupAccountSidW failure classifying SID " + sid.Value + ": " +
            new Win32Exception(win32Error).Message,
            new Win32Exception(win32Error));
        }
      }
      return false;
    }

    static bool IsIndividualUserSid(SecurityIdentifier sid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (sid == null || IsBroadUntrustedPrincipal(sid) || IsAdminOrSystemSid(sid)) return false;
      if (sid.Value.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) return false;
      byte[] raw = new byte[sid.BinaryLength];
      sid.GetBinaryForm(raw, 0);
      IntPtr ptr = Marshal.AllocHGlobal(raw.Length);
      try {
        Marshal.Copy(raw, 0, ptr, raw.Length);
        return IsIndividualUserSidPtr(ptr, propagateTransientErrors, knownActiveSandboxSids);
      } finally {
        Marshal.FreeHGlobal(ptr);
      }
    }

    // [Pi R13 #3 + DSH R14 #8 + OC R12 #16] Verify whether an earlier AccessDenied
    // ACE targets a provably strictly different individual SidTypeUser account. When
    // propagateTransientErrors == true (during state-file DACL construction),
    // NEVER catch/swallow IOException or UnauthorizedAccessException from
    // TryLookupSidNameUse (e.g. RPC 1722 or ERROR_NONE_MAPPED on S-1-5-21-* for
    // User C), so we fail closed instead of silently omitting authorized User B!
    // When propagateTransientErrors == false (validating incoming untrusted state
    // files), conservatively returns false on lookup failure.
    static bool IsProvablyDifferentIndividualUserSid(
        IntPtr aceSid,
        SecurityIdentifier acePrincipal,
        SecurityIdentifier candidateSid,
        bool propagateTransientErrors = false,
        List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (aceSid == IntPtr.Zero || acePrincipal == null || candidateSid == null) return false;
      if (acePrincipal.Equals(candidateSid)) return false;
      if (IsBroadUntrustedPrincipal(acePrincipal) || IsAdminOrSystemSid(acePrincipal)) return false;
      int sidUse;
      int win32Error;
      if (TryLookupSidNameUse(aceSid, out sidUse, out win32Error)) {
        return sidUse == SID_NAME_USE_USER;
      }
      if (win32Error == ERROR_NONE_MAPPED && IsKnownActiveSandboxSid(acePrincipal, knownActiveSandboxSids)) {
        return true;
      }
      return IsIndividualUserSidPtr(aceSid, propagateTransientErrors, knownActiveSandboxSids);
    }

    // [Pi R7 P2 #15 + Pi R8 P1 #6 + OC R10 #5 + Pi R13 #3 + DSH R14 #8 + OC R12 #16]
    // Inspect workspacePath's own DACL to verify whether candidateSid (strictly an
    // individual SidTypeUser account) is explicitly authorized on workspacePath
    // with no applicable Deny ACE.
    // Conservatively fails closed on ANY AccessDenied ACE covering remaining
    // required rights unless the denied trustee is provably a strictly different
    // individual SidTypeUser via IsProvablyDifferentIndividualUserSid (propagating
    // transient LookupAccountSidW failures / S-1-5-21-* ERROR_NONE_MAPPED as
    // IOException when propagateTransientErrors == true, and conservatively
    // returning false when propagateTransientErrors == false). Also rejects
    // reparse points, NULL DACLs, broad principals, non-user candidates, and
    // unknown/callback ACE types, while always propagating transient Win32
    // GetNamedSecurityInfoW access/I/O failures as UnauthorizedAccessException / IOException.
    static bool WorkspaceAuthorizesUserSid(string workspacePath, SecurityIdentifier candidateSid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (String.IsNullOrEmpty(workspacePath) || candidateSid == null) return false;
      if (IsBroadUntrustedPrincipal(candidateSid)) return false;
      if (!IsIndividualUserSid(candidateSid, propagateTransientErrors, knownActiveSandboxSids)) return false;
      FileAttributes attrs;
      try {
        attrs = File.GetAttributes(workspacePath);
      } catch (FileNotFoundException) {
        return false;
      } catch (DirectoryNotFoundException) {
        return false;
      }
      if ((attrs & FileAttributes.ReparsePoint) != 0) return false;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(workspacePath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (IsDefinitivePathAbsenceWin32Error((int)err)) return false;
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting workspace DACL on " + workspacePath);
        throw new IOException("Failed to inspect workspace DACL on " + workspacePath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (daclPtr == IntPtr.Zero) return false;
        uint aceCount = GetAclAceCount(daclPtr);
        uint remaining = WORKSPACE_AUTHORIZED_READ_MASK;
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) {
            int aceErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect ACE in workspace DACL on " + workspacePath + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
          }
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE && header.AceType != ACCESS_DENIED_ACE_TYPE) return false;
          if (header.AceSize < 16) return false;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) return false;
          uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
            if ((expandedMask & remaining) != 0) {
              if (!IsProvablyDifferentIndividualUserSid(aceSid, acePrincipal, candidateSid, propagateTransientErrors, knownActiveSandboxSids)) {
                return false;
              }
            }
          } else if (acePrincipal.Equals(candidateSid)) {
            remaining &= ~expandedMask;
            if (remaining == 0) return true;
          }
        }
        return remaining == 0;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // [OC R11 #4 + Pi R13 #3 + DSH R14 #8 + OC R12 #16] Handle-pinned workspace
    // authorization check reading owner + DACL directly from an already-pinned
    // non-reparse workspaceHandle via GetSecurityInfo(OWNER_SECURITY_INFORMATION |
    // DACL_SECURITY_INFORMATION). Enables multi-account state-file ACE & owner
    // validation across same-volume workspace renames (OldName -> NewName) and
    // drive-letter reassignments without touching a missing, replaced, or
    // junction old pathname!
    static bool WorkspaceAuthorizesUserSidOnHandle(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid || candidateSid == null) return false;
      if (IsBroadUntrustedPrincipal(candidateSid)) return false;
      if (!IsIndividualUserSid(candidateSid, propagateTransientErrors, knownActiveSandboxSids)) return false;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(workspaceHandle, out info)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (infoErr == 5)
          throw new UnauthorizedAccessException("Access denied inspecting workspace handle attributes");
        throw new IOException("Failed to inspect workspace handle attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(workspaceHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting workspace security on pinned handle");
        throw new IOException("Failed to inspect workspace security on pinned handle: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
        if (daclPtr == IntPtr.Zero) return false;
        uint aceCount = GetAclAceCount(daclPtr);
        uint remaining = WORKSPACE_AUTHORIZED_READ_MASK;
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) {
            int aceErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect ACE in pinned workspace DACL: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
          }
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE && header.AceType != ACCESS_DENIED_ACE_TYPE) return false;
          if (header.AceSize < 16) return false;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) return false;
          uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
            if ((expandedMask & remaining) != 0) {
              if (!IsProvablyDifferentIndividualUserSid(aceSid, acePrincipal, candidateSid, propagateTransientErrors, knownActiveSandboxSids)) {
                return false;
              }
            }
          } else if (acePrincipal.Equals(candidateSid)) {
            remaining &= ~expandedMask;
            if (remaining == 0) return true;
          }
        }
        return remaining == 0;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // [Pi R8 P2 #14 + OC R10 #5 + OC R11 #10 + Pi R13 #3 + DSH R14 #8 + OC R12 #16]
    // Enumerate all non-broad individual user SIDs (SidTypeUser) explicitly
    // authorized by workspacePath's DACL (passing WorkspaceAuthorizesUserSid(..., true, knownActiveSandboxSids))
    // so machine-wide %ProgramData% state files created by Owner A immediately grant
    // authorized User B least-privilege access (Read|Write|Delete|ReadPermissions|
    // Synchronize, explicitly NO ChangePermissions/WRITE_DAC and NO
    // TakeOwnership/WRITE_OWNER) enabling symmetric cross-account joining
    // regardless of launch order. Cleanly skips verified active UnitFlow synthetic
    // restricted-token SIDs (knownActiveSandboxSids) on ERROR_NONE_MAPPED (1332),
    // while STILL propagating transient Win32/LookupAccountSidW failures AND
    // ERROR_NONE_MAPPED (1332) on unknown S-1-5-21-* / S-1-12-1-* account SIDs!
    static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSids(string workspacePath, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      var authorized = new List<SecurityIdentifier>();
      if (String.IsNullOrEmpty(workspacePath)) return authorized;
      FileAttributes attrs;
      try {
        attrs = File.GetAttributes(workspacePath);
      } catch (FileNotFoundException) {
        return authorized;
      } catch (DirectoryNotFoundException) {
        return authorized;
      }
      if ((attrs & FileAttributes.ReparsePoint) != 0) return authorized;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(workspacePath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (IsDefinitivePathAbsenceWin32Error((int)err)) return authorized;
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied enumerating authorized users on workspace DACL " + workspacePath);
        throw new IOException("Failed to enumerate authorized users on workspace DACL " + workspacePath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (daclPtr == IntPtr.Zero) return authorized;
        uint aceCount = GetAclAceCount(daclPtr);
        var seen = new List<SecurityIdentifier>();
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) {
            int aceErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect ACE enumerating workspace authorized users on " + workspacePath + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
          }
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) continue;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) continue;
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (IsBroadUntrustedPrincipal(acePrincipal) || IsAdminOrSystemSid(acePrincipal)) continue;
          if (IsSidInList(acePrincipal, seen)) continue;
          seen.Add(acePrincipal);
          if (IsIndividualUserSidPtr(aceSid, true, knownActiveSandboxSids) && WorkspaceAuthorizesUserSid(workspacePath, acePrincipal, true, knownActiveSandboxSids)) {
            authorized.Add(acePrincipal);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
      return authorized;
    }

    static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSidsOnHandle(SafeFileHandle workspaceHandle, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      var authorized = new List<SecurityIdentifier>();
      if (workspaceHandle == null || workspaceHandle.IsInvalid) return authorized;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(workspaceHandle, out info)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (infoErr == 5)
          throw new UnauthorizedAccessException("Access denied inspecting workspace handle attributes");
        throw new IOException("Failed to inspect workspace handle attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return authorized;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(workspaceHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied enumerating authorized users on pinned workspace DACL");
        throw new IOException("Failed to enumerate authorized users on pinned workspace DACL: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return authorized;
        if (daclPtr == IntPtr.Zero) return authorized;
        uint aceCount = GetAclAceCount(daclPtr);
        var seen = new List<SecurityIdentifier>();
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) {
            int aceErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect ACE enumerating pinned workspace authorized users: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
          }
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) continue;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) continue;
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (IsBroadUntrustedPrincipal(acePrincipal) || IsAdminOrSystemSid(acePrincipal)) continue;
          if (IsSidInList(acePrincipal, seen)) continue;
          seen.Add(acePrincipal);
          if (IsIndividualUserSidPtr(aceSid, true, knownActiveSandboxSids) && WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, acePrincipal, true, knownActiveSandboxSids)) {
            authorized.Add(acePrincipal);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
      return authorized;
    }

    static SecurityIdentifier CurrentUserSid() {
      using (var identity = WindowsIdentity.GetCurrent()) {
        return identity != null ? identity.User : null;
      }
    }

    static bool IsCurrentProcessAdminOrSystem() {
      using (var identity = WindowsIdentity.GetCurrent()) {
        if (identity == null) return false;
        if (identity.User != null && identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
      }
    }

    static bool IsAdminOrSystemSid(SecurityIdentifier sid) {
      if (sid == null) return false;
      return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
             sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
    }

    static bool IsBroadUntrustedPrincipal(SecurityIdentifier sid) {
      if (sid == null) return true;
      if (sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
          sid.IsWellKnown(WellKnownSidType.WorldSid) ||
          sid.IsWellKnown(WellKnownSidType.AnonymousSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinGuestsSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinPowerUsersSid) ||
          sid.IsWellKnown(WellKnownSidType.InteractiveSid) ||
          sid.IsWellKnown(WellKnownSidType.NetworkSid) ||
          sid.IsWellKnown(WellKnownSidType.BatchSid) ||
          sid.IsWellKnown(WellKnownSidType.DialupSid) ||
          sid.IsWellKnown(WellKnownSidType.TerminalServerSid) ||
          sid.IsWellKnown(WellKnownSidType.LocalSid) ||
          sid.IsWellKnown(WellKnownSidType.NullSid) ||
          sid.IsWellKnown(WellKnownSidType.CreatorOwnerSid) ||
          sid.IsWellKnown(WellKnownSidType.CreatorGroupSid)) {
        return true;
      }
      string val = sid.Value;
      if (val.StartsWith("S-1-5-32-", StringComparison.Ordinal) &&
          !sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      return String.Equals(val, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
             String.Equals(val, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsSpecificUserAccountSid(SecurityIdentifier sid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      if (!(sid.IsAccountSid() || sid.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal))) return false;
      return IsIndividualUserSid(sid, false);
    }

    // [Pi R9 #8 + Pi R13 #3 + DSH R14 #8 + OC R12 #16] Only trust or grant
    // FullControl to workspaceOwnerSid when it is LocalSystemSid,
    // BuiltinAdministratorsSid, or a verified individual user account
    // (SidTypeUser via LookupAccountSidW) — NEVER a named non-admin local/domain
    // group (SidTypeGroup / SidTypeAlias) or broad principal!
    static bool IsTrustedWorkspaceOwnerSid(SecurityIdentifier sid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      if (sid == null) return false;
      if (IsAdminOrSystemSid(sid)) return true;
      if (IsBroadUntrustedPrincipal(sid)) return false;
      return IsIndividualUserSid(sid, propagateTransientErrors, knownActiveSandboxSids);
    }

    // OC R7 P2 #15 / DSH R9 #19 / Pi R9 #8 / OC R12 #16: Include CurrentUserSid()
    // alongside SYSTEM, BuiltinAdministrators, and (ONLY when admin/SYSTEM or
    // verified SidTypeUser) workspaceOwnerSid — NEVER trusting a named non-admin
    // group that owns a workspace.
    static List<SecurityIdentifier> TrustedStateSids(SecurityIdentifier workspaceOwnerSid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      var sids = new List<SecurityIdentifier>();
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      sids.Add(systemSid);
      sids.Add(adminsSid);
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        sids.Add(currentUserSid);
      }
      if (workspaceOwnerSid != null &&
          !workspaceOwnerSid.Equals(systemSid) &&
          !workspaceOwnerSid.Equals(adminsSid) &&
          (currentUserSid == null || !workspaceOwnerSid.Equals(currentUserSid)) &&
          IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, propagateTransientErrors, knownActiveSandboxSids)) {
        sids.Add(workspaceOwnerSid);
      }
      return sids;
    }

    static List<SecurityIdentifier> TrustedStateSids(string workspacePath) {
      SecurityIdentifier workspaceOwner = TryGetOwnerSidOrNullIfAbsent(workspacePath);
      return TrustedStateSids(workspaceOwner, false);
    }

    static bool IsTrustedOwnerOrWriterSid(SecurityIdentifier candidate, SecurityIdentifier currentUserSid, SecurityIdentifier workspaceOwnerSid) {
      if (candidate == null) return false;
      if (IsAdminOrSystemSid(candidate)) return true;
      if (currentUserSid != null && candidate.Equals(currentUserSid)) return true;
      if (workspaceOwnerSid != null && IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, false) && candidate.Equals(workspaceOwnerSid)) return true;
      return false;
    }

    static DirectorySecurity BuildSharedParentDirSecurity(SecurityIdentifier explicitOwner) {
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      if (explicitOwner != null) ds.SetOwner(explicitOwner);
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
        FileSystemRights.ReadAndExecute | FileSystemRights.ReadPermissions | FileSystemRights.Synchronize,
        InheritanceFlags.None,
        PropagationFlags.None,
        AccessControlType.Allow));
      return ds;
    }

    // Standard Windows sticky-directory ACL for %ProgramData%\UnitFlow\grants:
    // SYSTEM & Administrators: FullControl; CREATOR OWNER: FullControl on
    // created subfolders/files only (InheritOnly); Authenticated Users:
    // ListDirectory | CreateFiles | AppendData | Traverse | ReadPermissions |
    // ReadAttributes | Synchronize ONLY on the directory itself
    // (InheritanceFlags.None — [DSH R12 #8] ListDirectory enables workspace
    // owner A to enumerate & sweep authorized user B's orphan records, and
    // ReadPermissions grants READ_CONTROL to inspect owner/DACL without granting
    // Delete/DeleteChild/Modify/WriteAttributes/WriteDac/WriteOwner or inheritable writes).
    static DirectorySecurity BuildStickySharedGrantsDirSecurity() {
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.InheritOnly,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
        FileSystemRights.ListDirectory | FileSystemRights.CreateFiles | FileSystemRights.AppendData |
        FileSystemRights.Traverse | FileSystemRights.ReadPermissions | FileSystemRights.ReadAttributes |
        FileSystemRights.Synchronize,
        InheritanceFlags.None,
        PropagationFlags.None,
        AccessControlType.Allow));
      return ds;
    }

    static DirectorySecurity BuildUserGrantsDirSecurity() {
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User;
      ds.AddAccessRule(new FileSystemAccessRule(
        systemSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        adminsSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        ds.AddAccessRule(new FileSystemAccessRule(
          currentUserSid,
          FileSystemRights.FullControl,
          InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
          PropagationFlags.None,
          AccessControlType.Allow));
      }
      return ds;
    }

    // Per-user UserGrantsDirectory() state files always grant FullControl to
    // { LocalSystemSid, BuiltinAdministratorsSid, CurrentUserSid() } only so
    // launching User B can always reopen, read, update, and delete its own
    // per-user state file even when targeting User A's workspace.
    static FileSecurity BuildPerUserStateFileSecurity() {
      var fs = new FileSecurity();
      fs.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUserSid = CurrentUserSid();
      fs.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
      fs.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        fs.AddAccessRule(new FileSystemAccessRule(currentUserSid, FileSystemRights.FullControl, AccessControlType.Allow));
      }
      return fs;
    }

    static bool IsRestrictiveOwnerRightsMask(uint expandedMask) {
      if ((expandedMask & (WRITE_DAC | WRITE_OWNER)) != 0) return false;
      if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0) return false;
      return true;
    }

    // [Pi R9 #8 + DSH R12 #9 + OC R10 #4 + Pi R13 #3 + DSH R14 #8] On
    // machine-wide %ProgramData% state files, grant FullControl ONLY to SYSTEM,
    // Administrators, and workspaceOwnerSid when workspaceOwnerSid is
    // SYSTEM/Administrators or a verified individual SidTypeUser (NEVER a named
    // non-admin group!). Unconditionally add an explicit OWNER RIGHTS (S-1-3-4)
    // Allow ACE granting strictly AUTHORIZED_USER_STATE_FILE_RIGHTS (zero
    // ChangePermissions / WRITE_DAC, zero TakeOwnership / WRITE_OWNER, zero
    // FullControl) so Windows Vista+ strips implicit object-owner WRITE_DAC from
    // any non-owner creator B while leaving explicit FullControl ACEs for
    // SYSTEM, Administrators, and verified trustedWorkspaceOwner A completely
    // intact! Grant a non-owner launching currentUserSid strictly
    // AUTHORIZED_USER_STATE_FILE_RIGHTS.
    static FileSecurity BuildWorkspaceBoundStateFileSecurity(SecurityIdentifier workspaceOwnerSid, bool propagateTransientErrors = false, List<SecurityIdentifier> knownActiveSandboxSids = null) {
      var fs = new FileSecurity();
      fs.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUserSid = CurrentUserSid();
      SecurityIdentifier trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, propagateTransientErrors, knownActiveSandboxSids)
        ? workspaceOwnerSid : null;
      fs.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
      fs.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
      fs.AddAccessRule(new FileSystemAccessRule(OwnerRightsSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
      if (trustedWorkspaceOwner != null && !trustedWorkspaceOwner.Equals(systemSid) && !trustedWorkspaceOwner.Equals(adminsSid)) {
        fs.AddAccessRule(new FileSystemAccessRule(trustedWorkspaceOwner, FileSystemRights.FullControl, AccessControlType.Allow));
      }
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid) &&
          (trustedWorkspaceOwner == null || !currentUserSid.Equals(trustedWorkspaceOwner))) {
        fs.AddAccessRule(new FileSystemAccessRule(currentUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
      }
      return fs;
    }

    sealed class UntrustedGrantsDirectoryException : IOException {
      public UntrustedGrantsDirectoryException(string message) : base(message) {}
    }

    sealed class SharedGrantsDirMissingListDirectoryException : IOException {
      public SharedGrantsDirMissingListDirectoryException(string message) : base(message) {}
    }

    static void VerifySharedGrantsDirectorySecurity(string grantsDir) {
      EnsureDirNotReparse(grantsDir);
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(grantsDir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting shared sandbox grants directory ACL: " + grantsDir);
      if (err != 0)
        throw new IOException("Failed to inspect shared sandbox grants directory ACL: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory has invalid owner SID; refusing to trust shared holder state");
        var dirOwner = new SecurityIdentifier(ownerPtr);
        // Machine-wide %ProgramData%\UnitFlow\grants MUST be owned strictly by
        // LocalSystemSid or BuiltinAdministratorsSid — NEVER by a standard user
        // SID — so no standard user can squat %ProgramData% or alter its DACL.
        if (!IsAdminOrSystemSid(dirOwner))
          throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory has untrusted owner SID (" + dirOwner.Value + "); expected LocalSystemSid or BuiltinAdministratorsSid");
        if (daclPtr == IntPtr.Zero)
          throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory has untrusted NULL DACL; refusing to trust shared holder state");
        uint aceCount = GetAclAceCount(daclPtr);
        uint authGrantedMask = 0;
        uint authDeniedMask = 0;
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox grants directory ACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
            if (header.AceSize >= 16) {
              IntPtr denySid = new IntPtr(acePtr.ToInt64() + 8);
              if (IsValidSid(denySid) && (header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                var denyPrincipal = new SecurityIdentifier(denySid);
                if (denyPrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                    denyPrincipal.IsWellKnown(WellKnownSidType.WorldSid)) {
                  authDeniedMask |= ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
                }
              }
            }
            continue;
          }
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new UntrustedGrantsDirectoryException("Unsupported or malformed ACE in shared sandbox grants directory ACL");
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new UntrustedGrantsDirectoryException("Invalid trustee SID in shared sandbox grants directory ACL");
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (IsAdminOrSystemSid(acePrincipal)) continue;
          uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
          bool inheritedByChildren = (header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) != 0;
          bool appliesToDir = (header.AceFlags & INHERIT_ONLY_ACE) == 0;
          if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) && !appliesToDir) continue;
          if (acePrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid)) {
            if (inheritedByChildren && (expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0) {
              throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory grants inheritable write/modify access to Authenticated Users");
            }
            if (appliesToDir && (expandedMask & SHARED_DIR_FORBIDDEN_MASK) != 0) {
              throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory grants delete/modify/permission-change access to Authenticated Users");
            }
            if (appliesToDir && (header.AceFlags & INHERITED_ACE) == 0) {
              authGrantedMask |= (expandedMask & ~authDeniedMask);
            }
            continue;
          }
          // Inspect EVERY other Allow ACE trustee (including World, Anonymous,
          // BuiltinUsers, and ANY unrelated named account/group SID): reject
          // write, create, append, delete, modify, change-permissions,
          // take-ownership, or inheritable-write bits.
          if (inheritedByChildren && (expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0) {
            throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory grants inheritable write/modify access to untrusted trustee: " + acePrincipal.Value);
          }
          if (appliesToDir && (expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0) {
            throw new UntrustedGrantsDirectoryException("Shared sandbox grants directory grants write/create/append/delete/modify/permission-change access to untrusted trustee: " + acePrincipal.Value);
          }
        }
        // [OC R10 #13] Require AuthenticatedUserSid to hold a non-inherited
        // Allow ACE granting ListDirectory | CreateFiles | Traverse (zero
        // forbidden bits) so orphan sweeps across accounts succeed cleanly.
        uint missingRequired = SHARED_DIR_AUTH_REQUIRED_MASK & ~authGrantedMask;
        if (missingRequired == unchecked((uint)FileSystemRights.ListDirectory)) {
          throw new SharedGrantsDirMissingListDirectoryException(
            "Shared sandbox grants directory lacks non-inherited ListDirectory permission for Authenticated Users; administrator re-provisioning required");
        }
        if (missingRequired != 0) {
          throw new UntrustedGrantsDirectoryException(
            "Shared sandbox grants directory lacks required non-inherited Authenticated Users permissions (ListDirectory | CreateFiles | Traverse); administrator re-provisioning required");
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // [OC R10 #13] When running elevated as Admin/SYSTEM on an existing
    // verified-owner non-reparse %ProgramData%\UnitFlow\grants directory that
    // only lacks ListDirectory (e.g. legacy 0x001200A6 ACL), upgrade its DACL
    // via a pinned handle using SetSecurityInfo(DACL_SECURITY_INFORMATION |
    // PROTECTED_DACL_SECURITY_INFORMATION) and BuildStickySharedGrantsDirSecurity()
    // without using pathname-based managed ACL setters.
    static void UpgradeSharedGrantsDirectoryDaclPinned(string grantsDir) {
      if (!IsCurrentProcessAdminOrSystem())
        throw new UnauthorizedAccessException("Administrator privileges required to upgrade shared sandbox grants directory ACL");
      using (SafeFileHandle handle = CreateFileW(
        grantsDir,
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening shared sandbox grants directory for ACL upgrade: " + grantsDir);
          throw new IOException("Failed to open pinned handle for shared sandbox grants directory ACL upgrade: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox grants directory handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state directory: " + grantsDir);
        if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Shared sandbox grants path is not a directory: " + grantsDir);
        IntPtr ownerPtr, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out group, out daclPtr, out sacl, out sd);
        if (err != 0)
          throw new IOException("Failed to re-verify pinned shared sandbox grants directory ACL before upgrade: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Shared sandbox grants directory has invalid owner SID; refusing to upgrade ACL");
          var dirOwner = new SecurityIdentifier(ownerPtr);
          if (!IsAdminOrSystemSid(dirOwner))
            throw new IOException("Shared sandbox grants directory has untrusted owner SID (" + dirOwner.Value + "); refusing to upgrade ACL");
          if (daclPtr == IntPtr.Zero)
            throw new IOException("Shared sandbox grants directory has untrusted NULL DACL; refusing to upgrade ACL");
          uint aceCount = GetAclAceCount(daclPtr);
          uint authGrantedMask = 0;
          uint authDeniedMask = 0;
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr))
              throw new IOException("Failed to inspect ACE in pinned shared sandbox grants directory ACL");
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if (header.AceSize >= 16) {
                IntPtr denySid = new IntPtr(acePtr.ToInt64() + 8);
                if (IsValidSid(denySid) && (header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                  var denyPrincipal = new SecurityIdentifier(denySid);
                  if (denyPrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                      denyPrincipal.IsWellKnown(WellKnownSidType.WorldSid)) {
                    authDeniedMask |= ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
                  }
                }
              }
              continue;
            }
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("Unsupported or malformed ACE in pinned shared sandbox grants directory ACL");
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid))
              throw new IOException("Invalid trustee SID in pinned shared sandbox grants directory ACL");
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (IsAdminOrSystemSid(acePrincipal)) continue;
            uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
            bool inheritedByChildren = (header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) != 0;
            bool appliesToDir = (header.AceFlags & INHERIT_ONLY_ACE) == 0;
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) && !appliesToDir) continue;
            if (acePrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid)) {
              if (inheritedByChildren && (expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0)
                throw new IOException("Shared sandbox grants directory grants inheritable write/modify access to Authenticated Users");
              if (appliesToDir && (expandedMask & SHARED_DIR_FORBIDDEN_MASK) != 0)
                throw new IOException("Shared sandbox grants directory grants delete/modify/permission-change access to Authenticated Users");
              if (appliesToDir && (header.AceFlags & INHERITED_ACE) == 0) {
                authGrantedMask |= (expandedMask & ~authDeniedMask);
              }
              continue;
            }
            if ((inheritedByChildren || appliesToDir) && (expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0)
              throw new IOException("Shared sandbox grants directory grants untrusted write access to trustee: " + acePrincipal.Value);
          }
          uint missingRequired = SHARED_DIR_AUTH_REQUIRED_MASK & ~authGrantedMask;
          if (missingRequired != unchecked((uint)FileSystemRights.ListDirectory)) {
            if (missingRequired == 0) return;
            throw new IOException("Shared sandbox grants directory cannot be auto-upgraded because required permissions beyond ListDirectory are missing");
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }

        DirectorySecurity canonical = BuildStickySharedGrantsDirSecurity();
        byte[] rawSd = canonical.GetSecurityDescriptorBinaryForm();
        IntPtr sdBuf = Marshal.AllocHGlobal(rawSd.Length);
        try {
          Marshal.Copy(rawSd, 0, sdBuf, rawSd.Length);
          bool daclPresent, daclDefaulted;
          IntPtr newDaclPtr;
          Check(GetSecurityDescriptorDacl(sdBuf, out daclPresent, out newDaclPtr, out daclDefaulted));
          if (!daclPresent || newDaclPtr == IntPtr.Zero)
            throw new IOException("Failed to build canonical protected DACL for shared sandbox grants directory upgrade");
          uint setErr = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            IntPtr.Zero,
            IntPtr.Zero,
            newDaclPtr,
            IntPtr.Zero);
          if (setErr == 5)
            throw new UnauthorizedAccessException("Access denied upgrading shared sandbox grants directory DACL: " + grantsDir);
          if (setErr != 0)
            throw new IOException("Failed to upgrade shared sandbox grants directory DACL: " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
        } finally {
          Marshal.FreeHGlobal(sdBuf);
        }
      }
    }

    static void VerifyUserGrantsDirectorySecurity(string dir) {
      EnsureDirNotReparse(dir);
      SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting per-user sandbox grants directory ACL: " + dir);
      if (err != 0)
        throw new IOException("Failed to inspect per-user sandbox grants directory ACL: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new UntrustedGrantsDirectoryException("Per-user sandbox grants directory has invalid owner SID; refusing to trust per-user holder state");
        var dirOwner = new SecurityIdentifier(ownerPtr);
        bool trustedOwner = IsAdminOrSystemSid(dirOwner) ||
          (currentUserSid != null && dirOwner.Equals(currentUserSid));
        if (!trustedOwner)
          throw new UntrustedGrantsDirectoryException("Per-user sandbox grants directory has untrusted owner SID (" + dirOwner.Value + "); expected LocalSystemSid, BuiltinAdministratorsSid, or current user SID");
        if (daclPtr == IntPtr.Zero)
          throw new UntrustedGrantsDirectoryException("Per-user sandbox grants directory has untrusted NULL DACL; refusing to trust per-user holder state");
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in per-user sandbox grants directory ACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new UntrustedGrantsDirectoryException("Unsupported or malformed ACE in per-user sandbox grants directory ACL");
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new UntrustedGrantsDirectoryException("Invalid trustee SID in per-user sandbox grants directory ACL");
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (IsAdminOrSystemSid(acePrincipal) || (currentUserSid != null && acePrincipal.Equals(currentUserSid))) continue;
          uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
          if ((expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK) != 0) {
            throw new UntrustedGrantsDirectoryException("Per-user sandbox grants directory grants write/modify/delete/admin access to untrusted trustee: " + acePrincipal.Value);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    sealed class UntrustedStateFileException : IOException {
      public UntrustedStateFileException(string message) : base(message) {}
    }

    static SafeFileHandle OpenPinnedStateFile(string file, uint desiredAccess) {
      SafeFileHandle handle = CreateFileW(
        file,
        desiredAccess,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle.IsInvalid) {
        int openErr = Marshal.GetLastWin32Error();
        handle.Dispose();
        if (openErr == 2)
          throw new FileNotFoundException("Shared sandbox state file not found: " + file, file);
        if (openErr == 3)
          throw new DirectoryNotFoundException("Shared sandbox state directory not found for: " + file);
        if (openErr == 5)
          throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file: " + file);
        throw new IOException("Failed to open shared sandbox state file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      return handle;
    }

    static SafeFileHandle DuplicatePinnedFileHandle(SafeFileHandle handle) {
      if (handle == null || handle.IsInvalid || handle.IsClosed)
        throw new IOException("Invalid pinned shared sandbox state file handle");
      bool addedRef = false;
      try {
        handle.DangerousAddRef(ref addedRef);
        IntPtr dup;
        if (!DuplicateHandle(GetCurrentProcess(), handle.DangerousGetHandle(), GetCurrentProcess(), out dup, 0, false, 2)) {
          int err = Marshal.GetLastWin32Error();
          throw new IOException("Failed to duplicate pinned shared sandbox state file handle: " + new Win32Exception(err).Message, new Win32Exception(err));
        }
        return new SafeFileHandle(dup, true);
      } finally {
        if (addedRef) handle.DangerousRelease();
      }
    }

    // [OC R9 #18] Bounded UTF-8 reader pinned directly to an already-verified
    // SafeFileHandle: reads at most maxBytes + 1 bytes through FileStream
    // (using a duplicated kernel handle so the caller's pinned SafeFileHandle
    // stays open for post-read metadata/owner verification), throwing
    // immediately if totalBytes > maxBytes BEFORE allocating any unbounded string!
    static string ReadPinnedBoundedStateFile(SafeFileHandle handle, int maxBytes = MAX_SHARED_STATE_BYTES) {
      if (maxBytes <= 0)
        throw new IOException("Invalid shared sandbox state byte limit");
      using (SafeFileHandle dup = DuplicatePinnedFileHandle(handle))
      using (var fs = new FileStream(dup, FileAccess.Read, 4096, false))
      using (var ms = new MemoryStream()) {
        if (fs.CanSeek && fs.Position != 0) {
          fs.Seek(0, SeekOrigin.Begin);
        }
        byte[] buffer = new byte[4096];
        int totalBytes = 0;
        while (true) {
          int remaining = (maxBytes + 1) - totalBytes;
          int toRead = remaining < buffer.Length ? remaining : buffer.Length;
          int n = fs.Read(buffer, 0, toRead);
          if (n <= 0) break;
          totalBytes += n;
          if (totalBytes > maxBytes)
            throw new IOException("Shared sandbox state file exceeds maximum allowed size");
          ms.Write(buffer, 0, n);
        }
        byte[] rawBytes = ms.ToArray();
        int offset = 0;
        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF) {
          offset = 3;
        }
        try {
          return new UTF8Encoding(false, true).GetString(rawBytes, offset, rawBytes.Length - offset);
        } catch (DecoderFallbackException e) {
          throw new IOException("Invalid UTF-8 in shared sandbox state file", e);
        }
      }
    }

    // [DSH R10 P2 #15 + OC R8 P2 #15 + OC R9 #18] Phase-1 handle-pinned pre-read
    // verification before reading an orphan state file when workspaceOwner is not
    // yet known:
    // - Verify directly on the pinned SafeFileHandle: reject reparse points,
    //   directories, hardlinks, oversized files (> 1 MiB), NULL DACLs, malformed
    //   ACEs, broad well-known owners (Everyone, Users, Authenticated Users,
    //   BUILTIN\Users, Interactive, Anonymous, Guests, etc.), and any Allow ACE
    //   granting access to a broad untrusted principal.
    // - Accept a non-broad user owner SID (e.g., authorized User B owning a
    //   machine-wide %ProgramData% state record on Owner A's workspace) past
    //   Phase 1 so LoadSharedState can read the small bounded JSON record from
    //   THAT SAME pinned handle and enforce strict workspace authorization in Phase 2!
    static SecurityIdentifier VerifySharedStateHandlePreliminary(SafeFileHandle handle, out ByHandleFileInformation fileInfo) {
      if (!GetFileInformationByHandle(handle, out fileInfo)) {
        int infoErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect shared sandbox state file attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        throw new UntrustedStateFileException("Reparse point in shared sandbox state");
      if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        throw new UntrustedStateFileException("Shared sandbox state path is a directory");
      if (fileInfo.NumberOfLinks != 1)
        throw new UntrustedStateFileException("Shared sandbox state file failed single-link verification");
      long fileSize = ((long)fileInfo.FileSizeHigh << 32) | fileInfo.FileSizeLow;
      if (fileSize < 0 || fileSize > MAX_SHARED_STATE_BYTES)
        throw new UntrustedStateFileException("Shared sandbox state file exceeds maximum allowed size");
      List<SecurityIdentifier> baseTrusted = TrustedStateSids((SecurityIdentifier)null);
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err == 2)
        throw new FileNotFoundException("Shared sandbox state file disappeared during preliminary inspection");
      if (err == 3)
        throw new DirectoryNotFoundException("Shared sandbox state directory disappeared during preliminary inspection");
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file security");
      if (err != 0)
        throw new IOException("Failed to inspect shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new UntrustedStateFileException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        if (IsBroadUntrustedPrincipal(fileOwner))
          throw new UntrustedStateFileException("Untrusted broad shared sandbox state file owner: " + fileOwner.Value);
        bool ownerInBaseTrusted = IsSidInList(fileOwner, baseTrusted);
        if (!ownerInBaseTrusted && !IsSpecificUserAccountSid(fileOwner))
          throw new UntrustedStateFileException("Untrusted non-account shared sandbox state file owner: " + fileOwner.Value);
        if (daclPtr == IntPtr.Zero)
          throw new UntrustedStateFileException("Shared sandbox state file has untrusted NULL DACL");
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file ACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new UntrustedStateFileException("Unsupported or malformed ACE in shared sandbox state file ACL");
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new UntrustedStateFileException("Invalid trustee SID in shared sandbox state file ACL");
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.Equals(OwnerRightsSid)) {
            uint ownerRightsMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
            if (!IsRestrictiveOwnerRightsMask(ownerRightsMask)) {
              throw new UntrustedStateFileException("Shared sandbox state file grants excessive OWNER RIGHTS (S-1-3-4) permissions");
            }
            continue;
          }
          if (IsBroadUntrustedPrincipal(acePrincipal)) {
            throw new UntrustedStateFileException("Shared sandbox state file grants access to untrusted broad principal: " + acePrincipal.Value);
          }
          if (!IsSidInList(acePrincipal, baseTrusted) && !acePrincipal.Equals(fileOwner) && !IsSpecificUserAccountSid(acePrincipal)) {
            throw new UntrustedStateFileException("Shared sandbox state file grants access to untrusted non-account principal: " + acePrincipal.Value);
          }
        }
        return fileOwner;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifySharedStateFilePreliminary(string file) {
      using (SafeFileHandle handle = OpenPinnedStateFile(file, READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        ByHandleFileInformation fileInfo;
        VerifySharedStateHandlePreliminary(handle, out fileInfo);
      }
    }

    // [DSH R10 P2 #15 + Pi R7 P2 #15 + OC R9 #18 + Pi R9 #8 + OC R10 #4]
    // Handle-pinned validation of shared state file metadata, owner, and DACL
    // against TrustedStateSids(workspaceOwnerSid), AND when workspacePath is
    // provided, allow a legitimate workspace-authorized User B (verified via
    // WorkspaceAuthorizesUserSid(workspacePath, sid)) who owns or holds an
    // explicit write ACE on the live machine-wide state file so workspace owner A
    // can seamlessly join & update B's live record while any unauthorized User C,
    // named group owner, or broad principal is rejected fail-closed!
    // Enforces OWNER RIGHTS (S-1-3-4) security: accepts restrictive OwnerRightsSid
    // (<= AUTHORIZED_USER_STATE_FILE_RIGHTS, zero WRITE_DAC/WRITE_OWNER/FullControl),
    // rejects excessive OwnerRightsSid ACEs, rejects WRITE_DAC/WRITE_OWNER on
    // non-owner machine-wide Allow ACEs, AND REQUIRES a non-inherit-only restrictive
    // OwnerRightsSid ACE whenever a machine-wide state file's owner is NOT SYSTEM,
    // Administrators, or trustedWorkspaceOwner!
    static List<SecurityIdentifier> VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
        SafeFileHandle handle,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        out SecurityIdentifier verifiedOwner,
        out ByHandleFileInformation fileInfo,
        bool perUserState = false,
        SafeFileHandle workspaceHandle = null) {
      verifiedOwner = null;
      if (!GetFileInformationByHandle(handle, out fileInfo)) {
        int infoErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect shared sandbox state file attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        throw new UntrustedStateFileException("Reparse point in shared sandbox state");
      if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        throw new UntrustedStateFileException("Shared sandbox state path is a directory");
      if (fileInfo.NumberOfLinks != 1)
        throw new UntrustedStateFileException("Shared sandbox state file failed single-link verification");
      long fileSize = ((long)fileInfo.FileSizeHigh << 32) | fileInfo.FileSizeLow;
      if (fileSize < 0 || fileSize > MAX_SHARED_STATE_BYTES)
        throw new UntrustedStateFileException("Shared sandbox state file exceeds maximum allowed size");
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      if (workspaceOwnerSid == null && hasWorkspaceHandle) {
        workspaceOwnerSid = GetHandleOwnerSid(workspaceHandle, workspacePath);
      }
      List<SecurityIdentifier> trusted = TrustedStateSids(workspaceOwnerSid);
      SecurityIdentifier trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid)
        ? workspaceOwnerSid : null;
      var extraAuthorizedWriters = new List<SecurityIdentifier>();
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err == 2)
        throw new FileNotFoundException("Shared sandbox state file disappeared during security verification");
      if (err == 3)
        throw new DirectoryNotFoundException("Shared sandbox state directory disappeared during security verification");
      if (err == 5)
        throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file security");
      if (err != 0)
        throw new IOException("Failed to inspect shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new UntrustedStateFileException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        bool ownerTrusted = IsSidInList(fileOwner, trusted);
        if (!ownerTrusted && !IsBroadUntrustedPrincipal(fileOwner)) {
          bool ownerAuthorizedByWorkspace = hasWorkspaceHandle
            ? WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, fileOwner)
            : (!String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, fileOwner));
          if (ownerAuthorizedByWorkspace) {
            trusted.Add(fileOwner);
            extraAuthorizedWriters.Add(fileOwner);
            ownerTrusted = true;
          }
        }
        if (!ownerTrusted)
          throw new UntrustedStateFileException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        if (daclPtr == IntPtr.Zero)
          throw new UntrustedStateFileException("Shared sandbox state file has untrusted NULL DACL");
        bool ownerIsPrivilegedOrWorkspaceOwner = IsAdminOrSystemSid(fileOwner) ||
          (trustedWorkspaceOwner != null && fileOwner.Equals(trustedWorkspaceOwner));
        bool hasRestrictiveOwnerRightsAce = false;
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file ACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new UntrustedStateFileException("Unsupported or malformed ACE in shared sandbox state file ACL");
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new UntrustedStateFileException("Invalid trustee SID in shared sandbox state file ACL");
          var acePrincipal = new SecurityIdentifier(aceSid);
          uint expandedMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
          if (acePrincipal.Equals(OwnerRightsSid)) {
            if (!IsRestrictiveOwnerRightsMask(expandedMask)) {
              throw new UntrustedStateFileException("Shared sandbox state file grants excessive OWNER RIGHTS (S-1-3-4) permissions");
            }
            if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
              hasRestrictiveOwnerRightsAce = true;
            }
            continue;
          }
          if (IsBroadUntrustedPrincipal(acePrincipal)) {
            throw new UntrustedStateFileException("Shared sandbox state file grants access to untrusted principal: " + acePrincipal.Value);
          }
          bool aceIsPrivilegedOrWorkspaceOwner = IsAdminOrSystemSid(acePrincipal) ||
            (trustedWorkspaceOwner != null && acePrincipal.Equals(trustedWorkspaceOwner));
          if (!perUserState && !aceIsPrivilegedOrWorkspaceOwner &&
              (workspaceOwnerSid != null || !acePrincipal.Equals(fileOwner)) &&
              (expandedMask & (WRITE_DAC | WRITE_OWNER | 0x03000000u)) != 0) {
            throw new UntrustedStateFileException("Machine-wide shared sandbox state file grants WRITE_DAC/WRITE_OWNER to non-owner principal: " + acePrincipal.Value);
          }
          if ((expandedMask & STATE_WRITE_MODIFY_MASK) == 0) continue;
          if (!IsSidInList(acePrincipal, trusted)) {
            bool aceAuthorizedByWorkspace = hasWorkspaceHandle
              ? WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, acePrincipal)
              : (!String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, acePrincipal));
            if (aceAuthorizedByWorkspace) {
              trusted.Add(acePrincipal);
              extraAuthorizedWriters.Add(acePrincipal);
            } else {
              throw new UntrustedStateFileException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
            }
          }
        }
        if (!perUserState && !ownerIsPrivilegedOrWorkspaceOwner && !hasRestrictiveOwnerRightsAce) {
          throw new UntrustedStateFileException("Machine-wide shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS (S-1-3-4) ACE: " + fileOwner.Value);
        }
        verifiedOwner = fileOwner;
        return extraAuthorizedWriters;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static List<SecurityIdentifier> VerifyTrustedSharedStateFileAndGetAuthorizedWriters(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null) {
      bool perUserState = IsPerUserGrantsDirectory(Path.GetDirectoryName(file), null);
      using (SafeFileHandle handle = OpenPinnedStateFile(file, READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        SecurityIdentifier owner;
        ByHandleFileInformation info;
        return VerifyTrustedSharedStateFileAndGetAuthorizedWriters(handle, workspaceOwnerSid, workspacePath, out owner, out info, perUserState, workspaceHandle);
      }
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid) {
      VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, null, null);
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath) {
      VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, workspacePath, null);
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle) {
      VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, workspacePath, workspaceHandle);
    }

    static void CollectAuthorizedWritersFromFile(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, List<SecurityIdentifier> sink, SafeFileHandle workspaceHandle = null) {
      if (String.IsNullOrEmpty(file) || sink == null) return;
      List<SecurityIdentifier> writers;
      try {
        writers = VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, workspacePath, workspaceHandle);
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      }
      for (int i = 0; i < writers.Count; ++i) {
        if (writers[i] != null && !IsSidInList(writers[i], sink)) {
          sink.Add(writers[i]);
        }
      }
    }

    static bool IsTrustedStateFile(string statePath, string workspacePath) {
      if (String.IsNullOrEmpty(statePath)) return false;
      try {
        SecurityIdentifier workspaceOwner = TryGetOwnerSidOrNullIfAbsent(workspacePath);
        VerifyTrustedSharedStateFileAndGetAuthorizedWriters(statePath, workspaceOwner, workspacePath);
        return true;
      } catch (IOException) {
        return false;
      } catch (UnauthorizedAccessException) {
        return false;
      }
    }

    static string EnsureSharedGrantsDir(string baseDir) {
      if (String.IsNullOrEmpty(baseDir)) return null;
      string unitFlowDir = Path.Combine(baseDir, "UnitFlow");
      string grantsDir = Path.Combine(unitFlowDir, "grants");
      if (Directory.Exists(grantsDir)) {
        EnsureDirNotReparse(unitFlowDir);
        if (!IsAdminOrSystemSid(GetOwnerSid(unitFlowDir)))
          throw new IOException("Shared sandbox parent directory has untrusted owner; expected LocalSystemSid or BuiltinAdministratorsSid");
        try {
          VerifySharedGrantsDirectorySecurity(grantsDir);
        } catch (SharedGrantsDirMissingListDirectoryException) {
          if (IsCurrentProcessAdminOrSystem()) {
            UpgradeSharedGrantsDirectoryDaclPinned(grantsDir);
            VerifySharedGrantsDirectorySecurity(grantsDir);
          } else {
            throw;
          }
        }
      } else {
        if (!IsCurrentProcessAdminOrSystem()) {
          // NEVER create %ProgramData%\UnitFlow\grants as a standard user:
          // doing so would set a standard user as owner and either DoS other
          // standard accounts or allow squatting.
          return null;
        }
        SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User;
        SecurityIdentifier explicitOwner = (currentUserSid != null && currentUserSid.IsWellKnown(WellKnownSidType.LocalSystemSid))
          ? new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)
          : new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (!Directory.Exists(unitFlowDir)) {
          Directory.CreateDirectory(unitFlowDir, BuildSharedParentDirSecurity(explicitOwner));
        }
        EnsureDirNotReparse(unitFlowDir);
        if (!IsAdminOrSystemSid(GetOwnerSid(unitFlowDir)))
          throw new IOException("Shared sandbox parent directory has untrusted owner; expected LocalSystemSid or BuiltinAdministratorsSid");
        DirectorySecurity ds = BuildStickySharedGrantsDirSecurity();
        ds.SetOwner(explicitOwner);
        try {
          Directory.CreateDirectory(grantsDir, ds);
        } catch (UnauthorizedAccessException e) {
          if (!Directory.Exists(grantsDir))
            throw new IOException("Cannot create canonical shared sandbox grants directory " + grantsDir + ": " + e.Message, e);
        }
        VerifySharedGrantsDirectorySecurity(grantsDir);
      }
      string probe = Path.Combine(grantsDir, ".probe-" + Guid.NewGuid().ToString("N"));
      try {
        FileSecurity probeSecurity = BuildWorkspaceBoundStateFileSecurity(WindowsIdentity.GetCurrent().User);
        using (var s = new FileStream(probe, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, probeSecurity)) {}
        File.Delete(probe);
      } catch (Exception e) {
        try { if (File.Exists(probe)) File.Delete(probe); } catch {}
        throw new IOException("Cannot access canonical shared sandbox grants directory " + grantsDir + ": " + e.Message, e);
      }
      return grantsDir;
    }

    // Store per-invocation .acl recovery journals (and verified per-user state
    // when machine-wide %ProgramData%\UnitFlow\grants is not admin-provisioned
    // and cross-account Mandatory Integrity Label coordination is not required)
    // in ONE canonical protected per-user directory.
    static string UserGrantsDirectory() {
      string userSid = WindowsIdentity.GetCurrent().User.Value;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      string dir;
      if (!String.IsNullOrEmpty(localAppData)) {
        string unitFlowDir = Path.Combine(localAppData, "UnitFlow");
        Directory.CreateDirectory(unitFlowDir);
        EnsureDirNotReparse(unitFlowDir);
        string grantsDir = Path.Combine(unitFlowDir, "grants");
        Directory.CreateDirectory(grantsDir);
        EnsureDirNotReparse(grantsDir);
        dir = Path.Combine(grantsDir, userSid);
      } else {
        dir = Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
      }
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity());
      }
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    // [Scheme B / J2] Producer-specific journal subdirectory under the canonical
    // per-user grants root (%LOCALAPPDATA%\UnitFlow\grants\<SID>\opencode) so
    // OpenCode .acl / .acl.pending / .protect files are strictly isolated from
    // other UnitFlow producers (Pi, DSH) while state-*.json and lpac-protect-*.bin
    // remain in the shared grants root for cross-host coordination.
    static string UserJournalDirectory(string userDirectory) {
      if (String.IsNullOrEmpty(userDirectory))
        throw new IOException("User grants directory is required for OpenCode journal subdirectory");
      EnsureDirNotReparse(userDirectory);
      string dir = Path.Combine(userDirectory, "opencode");
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity());
      }
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    static string TryGetExistingUserJournalDir(string existingUserDir) {
      if (String.IsNullOrEmpty(existingUserDir)) return null;
      string dir = Path.Combine(existingUserDir, "opencode");
      bool isReparseOrNonDir;
      if (!TryProbeExistingDirectoryPinned(dir, out isReparseOrNonDir)) return null;
      if (isReparseOrNonDir) return null;
      try {
        EnsureDirNotReparse(existingUserDir);
        EnsureDirNotReparse(dir);
        VerifyUserGrantsDirectorySecurity(dir);
        return dir;
      } catch (UntrustedGrantsDirectoryException) {
        return null;
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static List<string> CollectExistingUserAclFiles(string existingUserDir) {
      var results = new List<string>();
      if (String.IsNullOrEmpty(existingUserDir)) return results;
      string existingJournalDir = TryGetExistingUserJournalDir(existingUserDir);
      string[] dirs = !String.IsNullOrEmpty(existingJournalDir)
        ? new string[] { existingJournalDir, existingUserDir }
        : new string[] { existingUserDir };
      for (int d = 0; d < dirs.Length; ++d) {
        string[] files;
        try { files = Directory.GetFiles(dirs[d], "*.acl"); }
        catch (IOException) { continue; }
        catch (UnauthorizedAccessException) { continue; }
        for (int i = 0; i < files.Length; ++i) {
          results.Add(files[i]);
        }
      }
      return results;
    }

    [ThreadStatic]
    static List<SecurityIdentifier> currentLaunchOwnAppContainerSids;

    [ThreadStatic]
    static SecurityIdentifier currentLaunchOwnRestrictedSid;

    static readonly Regex UnitFlowProfileNameRegex = new Regex(
      @"\AUnitFlow\.[0-9a-f]{32}\z",
      RegexOptions.CultureInvariant);

    static bool IsUnitFlowProfileName(string profile) {
      return !String.IsNullOrEmpty(profile) && UnitFlowProfileNameRegex.IsMatch(profile);
    }

    // [OC R13 #10 + OC R12 #16] Deterministically derive the per-launch Tier 3
    // synthetic restricted-token SID ("S-1-5-21-<u0>-<u1>-<u2>-<u3>") from a
    // valid UnitFlow.<32-hex> profile via SHA-256("UnitFlow-RestrictedToken-SID:" + profile).
    // Allows cross-account overlapping launches on NTFS (where state-<fid64>.json
    // uses strictly legacy {pid, startTimeUtc, id} holder JSON with zero extra
    // fields and User B cannot read User A's per-user .acl journal!) to derive
    // User A's live synthetic restricted-token SID straight from holder.Id!
    static SecurityIdentifier TryDeriveRestrictedTokenSid(string profile) {
      if (!IsUnitFlowProfileName(profile)) return null;
      byte[] digest;
      using (var sha = SHA256.Create()) {
        digest = sha.ComputeHash(Encoding.UTF8.GetBytes("UnitFlow-RestrictedToken-SID:" + profile));
      }
      if (digest == null || digest.Length < 16) return null;
      uint u0 = BitConverter.ToUInt32(digest, 0);
      uint u1 = BitConverter.ToUInt32(digest, 4);
      uint u2 = BitConverter.ToUInt32(digest, 8);
      uint u3 = BitConverter.ToUInt32(digest, 12);
      return new SecurityIdentifier(String.Format(
        CultureInfo.InvariantCulture,
        "S-1-5-21-{0}-{1}-{2}-{3}",
        u0, u1, u2, u3));
    }

    static bool IsNonBroadAppContainerOrCapabilitySid(SecurityIdentifier sid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      string val = sid.Value;
      if (String.Equals(val, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
          String.Equals(val, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      if (val.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase)) {
        string[] parts = val.Split('-');
        return parts.Length >= 8;
      }
      if (val.StartsWith("S-1-15-3-1024-", StringComparison.OrdinalIgnoreCase)) {
        string[] parts = val.Split('-');
        return parts.Length >= 10;
      }
      return false;
    }

    // [OC R9 #16] Accept ONLY verified non-broad UnitFlow AppContainer profile
    // or workspace capability SIDs tracked from the current user's trusted
    // per-user .acl journals or this launcher's own AppContainer profile —
    // NEVER broad S-1-15-2-1 (ALL APPLICATION PACKAGES), S-1-15-2-2 (ALL
    // RESTRICTED APPLICATION PACKAGES), arbitrary foreign AppContainer SIDs,
    // other users, or any groups!
    static bool IsTrackedOwnAppContainerSid(SecurityIdentifier candidate, List<SecurityIdentifier> trackedOwnAppContainerSids) {
      if (candidate == null || trackedOwnAppContainerSids == null || trackedOwnAppContainerSids.Count == 0) return false;
      if (!IsNonBroadAppContainerOrCapabilitySid(candidate)) return false;
      return IsSidInList(candidate, trackedOwnAppContainerSids);
    }

    static void AddDerivedUnitFlowAppContainerSids(string profile, List<SecurityIdentifier> sink) {
      if (String.IsNullOrEmpty(profile) || sink == null || !UnitFlowProfileNameRegex.IsMatch(profile)) return;
      IntPtr acSidPtr = IntPtr.Zero;
      try {
        if (DeriveAppContainerSidFromAppContainerName(profile, out acSidPtr) == 0 &&
            acSidPtr != IntPtr.Zero && IsValidSid(acSidPtr)) {
          var acSid = new SecurityIdentifier(acSidPtr);
          if (IsNonBroadAppContainerOrCapabilitySid(acSid) && !IsSidInList(acSid, sink)) {
            sink.Add(acSid);
          }
        }
      } catch (Exception) {
      } finally {
        if (acSidPtr != IntPtr.Zero) FreeSid(acSidPtr);
      }
      try {
        SecurityIdentifier capSid = WorkspaceCapability(profile + ".workspace");
        if (IsNonBroadAppContainerOrCapabilitySid(capSid) && !IsSidInList(capSid, sink)) {
          sink.Add(capSid);
        }
      } catch (Exception) {
      }
    }

    static bool VerifyTrustedUserJournalHandle(SafeFileHandle handle, SecurityIdentifier currentUserSid) {
      if (handle == null || handle.IsInvalid || currentUserSid == null) return false;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(handle, out info)) return false;
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
      if (info.NumberOfLinks != 1) return false;
      long fileSize = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
      if (fileSize < 0 || fileSize > MAX_SHARED_STATE_BYTES) return false;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) return false;
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
        var owner = new SecurityIdentifier(ownerPtr);
        return IsAdminOrSystemSid(owner) || owner.Equals(currentUserSid);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static byte[] ReadPinnedBoundedBytes(SafeFileHandle handle, int maxBytes = MAX_SHARED_STATE_BYTES) {
      if (maxBytes <= 0)
        throw new IOException("Invalid bounded file byte limit");
      using (SafeFileHandle dup = DuplicatePinnedFileHandle(handle))
      using (var fs = new FileStream(dup, FileAccess.Read, 4096, false))
      using (var ms = new MemoryStream()) {
        if (fs.CanSeek && fs.Position != 0) {
          fs.Seek(0, SeekOrigin.Begin);
        }
        byte[] buffer = new byte[4096];
        int totalBytes = 0;
        while (true) {
          int remaining = (maxBytes + 1) - totalBytes;
          int toRead = remaining < buffer.Length ? remaining : buffer.Length;
          int n = fs.Read(buffer, 0, toRead);
          if (n <= 0) break;
          totalBytes += n;
          if (totalBytes > maxBytes)
            throw new IOException("Bounded pinned file read exceeded maximum allowed size");
          ms.Write(buffer, 0, n);
        }
        return ms.ToArray();
      }
    }

    // [OC R9 #16 + Scheme B / J2] Before gating %LOCALAPPDATA% on
    // IsStrictlySingleUserWorkspace for a self-owned workspace, sweep any stale
    // per-user .acl recovery journals owned by currentUserSid across BOTH
    // UserJournalDirectory (opencode\) AND legacy root userDirectory (skipping
    // foreign-schema root journals safely without deleting them) so a stranded
    // AppContainer ACE left by an interrupted launch is reconciled before the
    // single-user DACL gate runs!
    static void ReconcileOwnStaleUserJournalsBeforeSingleUserCheck(SecurityIdentifier currentUserSid) {
      if (currentUserSid == null) return;
      try {
        string existingUserDir = TryGetExistingUserGrantsDir();
        if (String.IsNullOrEmpty(existingUserDir)) return;
        string existingJournalDir = TryGetExistingUserJournalDir(existingUserDir);
        Serialized("", delegate {
          var scanDirs = new List<KeyValuePair<string, bool>>();
          if (!String.IsNullOrEmpty(existingJournalDir)) {
            scanDirs.Add(new KeyValuePair<string, bool>(existingJournalDir, false));
          }
          scanDirs.Add(new KeyValuePair<string, bool>(existingUserDir, true));
          for (int d = 0; d < scanDirs.Count; ++d) {
            string scanDir = scanDirs[d].Key;
            bool skipForeign = scanDirs[d].Value;
            string[] files;
            try { files = Directory.GetFiles(scanDir, "*.acl"); }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
            for (int i = 0; i < files.Length; ++i) {
              string file = files[i];
              try {
                using (SafeFileHandle metaHandle = CreateFileW(
                  file,
                  READ_CONTROL | FILE_READ_ATTRIBUTES,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  IntPtr.Zero,
                  OPEN_EXISTING,
                  FILE_FLAG_OPEN_REPARSE_POINT,
                  IntPtr.Zero)) {
                  if (metaHandle.IsInvalid || !VerifyTrustedUserJournalHandle(metaHandle, currentUserSid)) {
                    continue;
                  }
                }
                FileStream stale;
                try { stale = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
                catch (IOException e) { if ((e.HResult & 65535) == 32) continue; throw; }
                bool shouldDelete = false;
                using (stale) {
                  if (skipForeign && !IsAffirmativelyOwnedLegacyOpenCodeJournal(stale)) {
                    continue;
                  }
                  Undo(existingUserDir, existingUserDir, stale);
                  shouldDelete = true;
                }
                if (shouldDelete) {
                  File.Delete(file);
                }
              } catch (IOException) {
              } catch (UnauthorizedAccessException) {
              }
            }
          }
        });
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {
      }
    }

    // [OC R9 #16 + Scheme B / J2] Collect verified non-broad UnitFlow
    // AppContainer profile and workspace capability SIDs belonging to
    // currentUserSid for workspacePath from trusted per-user .acl journals in
    // BOTH UserJournalDirectory (opencode\) and legacy root userDirectory (and
    // this launcher's own AppContainer profile) so concurrent AppContainer
    // launches on a single-user workspace pass IsStrictlySingleUserWorkspace
    // cleanly without admitting broad S-1-15-2-1 / S-1-15-2-2 or any foreign SID.
    static List<SecurityIdentifier> CollectTrackedOwnAppContainerSids(string workspacePath, SecurityIdentifier currentUserSid) {
      var tracked = new List<SecurityIdentifier>();
      if (currentLaunchOwnAppContainerSids != null) {
        for (int i = 0; i < currentLaunchOwnAppContainerSids.Count; ++i) {
          SecurityIdentifier ownSid = currentLaunchOwnAppContainerSids[i];
          if (IsNonBroadAppContainerOrCapabilitySid(ownSid) && !IsSidInList(ownSid, tracked)) {
            tracked.Add(ownSid);
          }
        }
      }
      if (currentUserSid == null || String.IsNullOrEmpty(workspacePath)) return tracked;
      try {
        string existingUserDir = TryGetExistingUserGrantsDir();
        if (String.IsNullOrEmpty(existingUserDir)) return tracked;
        Serialized("", delegate {
          List<string> files = CollectExistingUserAclFiles(existingUserDir);
          for (int i = 0; i < files.Count; ++i) {
            string file = files[i];
            string fileNameNoExt = Path.GetFileNameWithoutExtension(file);
            if (String.IsNullOrEmpty(fileNameNoExt) || !UnitFlowProfileNameRegex.IsMatch(fileNameNoExt)) {
              continue;
            }
            using (SafeFileHandle handle = CreateFileW(
              file,
              GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ | FILE_SHARE_WRITE,
              IntPtr.Zero,
              OPEN_EXISTING,
              FILE_FLAG_OPEN_REPARSE_POINT,
              IntPtr.Zero)) {
              if (!handle.IsInvalid) {
                try {
                  if (!VerifyTrustedUserJournalHandle(handle, currentUserSid)) continue;
                  byte[] raw = ReadPinnedBoundedBytes(handle, MAX_SHARED_STATE_BYTES);
                  using (var ms = new MemoryStream(raw, false))
                  using (var reader = new BinaryReader(ms, Encoding.UTF8)) {
                    string id = reader.ReadString();
                    string sidStr = reader.ReadString();
                    bool isApp = reader.ReadBoolean();
                    string journalWorkspace = reader.ReadString();
                    if (!isApp) continue;
                    if (!String.Equals(id, fileNameNoExt, StringComparison.Ordinal)) continue;
                    if (!SameTargetFileOrPath(journalWorkspace, workspacePath, null)) continue;
                    var derived = new List<SecurityIdentifier>();
                    AddDerivedUnitFlowAppContainerSids(id, derived);
                    if (derived.Count == 0) continue;
                    var recordedSid = new SecurityIdentifier(sidStr);
                    if (!IsNonBroadAppContainerOrCapabilitySid(recordedSid) || !IsSidInList(recordedSid, derived)) {
                      continue;
                    }
                    for (int k = 0; k < derived.Count; ++k) {
                      if (!IsSidInList(derived[k], tracked)) tracked.Add(derived[k]);
                    }
                  }
                } catch (Exception) {
                }
              } else {
                int openErr = Marshal.GetLastWin32Error();
                if (openErr == 32) {
                  // Live rolling-upgrade launcher holding FileShare.None on a
                  // verified currentUserSid-owned UnitFlow.<guid>.acl journal:
                  // verify metadata/owner on a pinned handle and derive its
                  // exact UnitFlow AppContainer profile & capability SIDs.
                  try {
                    using (SafeFileHandle metaHandle = CreateFileW(
                      file,
                      READ_CONTROL | FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      IntPtr.Zero,
                      OPEN_EXISTING,
                      FILE_FLAG_OPEN_REPARSE_POINT,
                      IntPtr.Zero)) {
                      if (!metaHandle.IsInvalid && VerifyTrustedUserJournalHandle(metaHandle, currentUserSid)) {
                        AddDerivedUnitFlowAppContainerSids(fileNameNoExt, tracked);
                      }
                    }
                  } catch (Exception) {
                  }
                }
              }
            }
          }
        });
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {
      }
      return tracked;
    }

    static bool IsJournalFileActivelyLeased(string file) {
      if (String.IsNullOrEmpty(file)) return false;
      using (SafeFileHandle exclusiveProbe = CreateFileW(
        file,
        GENERIC_READ,
        0,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (!exclusiveProbe.IsInvalid) {
          return false;
        }
        return Marshal.GetLastWin32Error() == 32;
      }
    }

    // [OC R12 #16 + Scheme B / J2] Collect verified active UnitFlow synthetic
    // restricted-token sandbox SIDs (S-1-5-21-*) from the current user's own
    // ACTIVE (exclusively leased with sharing violation 32) trusted per-user
    // .acl journals across BOTH UserJournalDirectory (opencode\) and legacy root
    // userDirectory matching targetPath / targetFileId (tolerating foreign-schema
    // root journals cleanly). Deliberately does NOT acquire Serialized("") so
    // it can be invoked safely inside path-mutex-protected SaveSharedState with
    // zero lock-order inversion!
    static void CollectTrackedActiveOwnRestrictedSids(
        string targetPath,
        string targetFileId,
        SecurityIdentifier currentUserSid,
        List<SecurityIdentifier> sink) {
      if (currentUserSid == null || sink == null) return;
      if (String.IsNullOrEmpty(targetPath) && String.IsNullOrEmpty(targetFileId)) return;
      try {
        string existingUserDir = TryGetExistingUserGrantsDir();
        if (String.IsNullOrEmpty(existingUserDir)) return;
        List<string> files = CollectExistingUserAclFiles(existingUserDir);
        string targetPeerFileId = null;
        if (!String.IsNullOrEmpty(targetPath) && !String.IsNullOrEmpty(targetFileId)) {
          try {
            string liveTargetId;
            TryGetNtfsFileIdentities(targetPath, targetFileId, false, out liveTargetId, out targetPeerFileId);
          } catch (Exception) {
            targetPeerFileId = null;
          }
        }
        for (int i = 0; i < files.Count; ++i) {
          string file = files[i];
          string fileNameNoExt = Path.GetFileNameWithoutExtension(file);
          if (String.IsNullOrEmpty(fileNameNoExt) || !UnitFlowProfileNameRegex.IsMatch(fileNameNoExt)) {
            continue;
          }
          if (!IsJournalFileActivelyLeased(file)) {
            continue;
          }
          using (SafeFileHandle handle = CreateFileW(
            file,
            GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero)) {
            if (handle.IsInvalid) continue;
            try {
              if (!VerifyTrustedUserJournalHandle(handle, currentUserSid)) continue;
              byte[] raw = ReadPinnedBoundedBytes(handle, MAX_SHARED_STATE_BYTES);
              using (var ms = new MemoryStream(raw, false))
              using (var reader = new BinaryReader(ms, Encoding.UTF8)) {
                string id = reader.ReadString();
                string sidStr = reader.ReadString();
                bool isApp = reader.ReadBoolean();
                string journalWorkspace = reader.ReadString();
                reader.ReadBoolean(); // readOnly
                if (isApp) continue;
                if (!String.Equals(id, fileNameNoExt, StringComparison.Ordinal)) continue;
                int deniedCount = reader.ReadInt32();
                if (deniedCount < 0 || deniedCount > MaxJournalPathListCount) continue;
                for (int d = 0; d < deniedCount; ++d) reader.ReadString();
                string journalWsFileId = "";
                var journalTargetFileIds = new List<string>();
                while (ms.Position < ms.Length) {
                  string entry = reader.ReadString();
                  if (entry.Length == 0) {
                    reader.ReadBoolean(); // restoreLabel
                    reader.ReadString();  // originalLabel
                    if (ms.Position < ms.Length) {
                      byte skipWsByte = reader.ReadByte(); // skipWorkspaceAcl (strict 0/1)
                      if (skipWsByte > 1) break;
                      int nullCount = reader.ReadInt32();
                      if (nullCount < 0 || nullCount > MaxJournalNullDaclCount) break;
                      for (int n = 0; n < nullCount; ++n) reader.ReadString();
                      if (ms.Position < ms.Length) {
                        journalWsFileId = reader.ReadString();
                        if (!String.IsNullOrEmpty(journalWsFileId)) journalTargetFileIds.Add(journalWsFileId);
                      }
                      if (ms.Position < ms.Length) {
                        int dFidCount = reader.ReadInt32();
                        if (dFidCount < 0 || dFidCount > MaxJournalPathListCount) break;
                        for (int df = 0; df < dFidCount; ++df) {
                          string f = reader.ReadString();
                          if (!String.IsNullOrEmpty(f)) journalTargetFileIds.Add(f);
                        }
                      }
                      if (ms.Position < ms.Length) {
                        int rFidCount = reader.ReadInt32();
                        if (rFidCount < 0 || rFidCount > MaxJournalPathListCount) break;
                        for (int rf = 0; rf < rFidCount; ++rf) {
                          string f = reader.ReadString();
                          if (!String.IsNullOrEmpty(f)) journalTargetFileIds.Add(f);
                        }
                      }
                    }
                    break;
                  }
                }
                bool targetsThisObject = false;
                if (!String.IsNullOrEmpty(targetFileId)) {
                  for (int f = 0; f < journalTargetFileIds.Count; ++f) {
                    if (FileIdMatchesLiveOrLegacyNtfs(journalTargetFileIds[f], targetFileId, targetPeerFileId)) {
                      targetsThisObject = true;
                      break;
                    }
                  }
                }
                if (!targetsThisObject && !String.IsNullOrEmpty(targetPath) && !String.IsNullOrEmpty(journalWorkspace)) {
                  if (SameTargetFileOrPath(journalWorkspace, targetPath, null, journalWsFileId)) {
                    targetsThisObject = true;
                  }
                }
                if (!targetsThisObject) continue;
                var recordedSid = new SecurityIdentifier(sidStr);
                if (IsDomainOrLocalAccountSid(recordedSid) && !IsSidInList(recordedSid, sink)) {
                  sink.Add(recordedSid);
                }
              }
            } catch (Exception) {
            }
          }
        }
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {
      }
    }

    // [OC R12 #16 + OC R13 #10] Assemble verified active UnitFlow synthetic
    // restricted-token sandbox SIDs (S-1-5-21-*) from:
    // 1) Already-loaded & verified trusted SharedPathState.Holders (live holders only):
    //    - Explicit h.SandboxSid when present (ReFS v2 schema or in-memory holder), AND
    //    - Deterministic TryDeriveRestrictedTokenSid(h.Id) for every live holder
    //      with IsUnitFlowProfileName(h.Id) (so cross-account User B on NTFS
    //      recognizes User A's active synthetic SID strictly from legacy
    //      {pid, startTimeUtc, id} JSON with zero extra fields!),
    // 2) Current launcher's own synthetic restricted-token SID, and
    // 3) Current user's own ACTIVE leased trusted per-user .acl journals.
    static List<SecurityIdentifier> CollectKnownActiveSandboxSids(SharedPathState state, string targetPath, string targetFileId) {
      var known = new List<SecurityIdentifier>();
      if (state != null && state.Holders != null) {
        for (int i = 0; i < state.Holders.Count; ++i) {
          PathHolder h = state.Holders[i];
          if (h == null) continue;
          if (!IsHolderAlive(h)) continue;
          if (!String.IsNullOrEmpty(h.SandboxSid)) {
            try {
              var sid = new SecurityIdentifier(h.SandboxSid);
              if (IsDomainOrLocalAccountSid(sid) && !IsSidInList(sid, known)) {
                known.Add(sid);
              }
            } catch (ArgumentException) {
            }
          }
          if (IsUnitFlowProfileName(h.Id)) {
            SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid(h.Id);
            if (derivedSid != null && IsDomainOrLocalAccountSid(derivedSid) && !IsSidInList(derivedSid, known)) {
              known.Add(derivedSid);
            }
          }
        }
      }
      if (currentLaunchOwnRestrictedSid != null &&
          IsDomainOrLocalAccountSid(currentLaunchOwnRestrictedSid) &&
          !IsSidInList(currentLaunchOwnRestrictedSid, known)) {
        known.Add(currentLaunchOwnRestrictedSid);
      }
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid != null && (!String.IsNullOrEmpty(targetPath) || !String.IsNullOrEmpty(targetFileId))) {
        CollectTrackedActiveOwnRestrictedSids(targetPath, targetFileId, currentUserSid, known);
      }
      return known;
    }

    // [DSH R11 #15 + OC R9 #16] Verify that a workspace's DACL grants Allow access
    // strictly to {LocalSystemSid, BuiltinAdministratorsSid, currentUserSid} PLUS
    // verified non-broad tracked UnitFlow AppContainer profile/capability SIDs
    // (IsTrackedOwnAppContainerSid) — zero other user SIDs, zero broad groups
    // (Users/Authenticated Users/Everyone), zero custom groups, zero broad App
    // Packages (S-1-15-2-1 / S-1-15-2-2), zero foreign AppContainer SIDs, and
    // zero unknown/callback ACEs.
    static bool IsStrictlySingleUserDacl(IntPtr daclPtr, SecurityIdentifier currentUserSid, List<SecurityIdentifier> trackedOwnAppContainerSids = null) {
      if (daclPtr == IntPtr.Zero || currentUserSid == null) return false;
      uint aceCount = GetAclAceCount(daclPtr);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(daclPtr, i, out acePtr)) return false;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (!IsValidSid(aceSid)) return false;
        var acePrincipal = new SecurityIdentifier(aceSid);
        if (IsAdminOrSystemSid(acePrincipal)) continue;
        if (acePrincipal.Equals(currentUserSid)) continue;
        if (IsTrackedOwnAppContainerSid(acePrincipal, trackedOwnAppContainerSids)) continue;
        return false;
      }
      return true;
    }

    // [DSH R11 #15 + OC R9 #16] Gate per-user %LOCALAPPDATA% fallback strictly
    // to workspaces proven to be single-user:
    // - Non-reparse target owned by currentUserSid with a non-NULL DACL whose
    //   Allow ACEs contain NO principal outside {SYSTEM, Administrators,
    //   currentUserSid} plus verified tracked own UnitFlow AppContainer SIDs.
    // - Must have a protected DACL (SE_DACL_PROTECTED) on the workspace itself
    //   OR on an ancestor boundary whose entire inheritance chain is non-reparse,
    //   owned strictly by {SYSTEM, Administrators, currentUserSid}, and grants
    //   Allow access strictly to {SYSTEM, Administrators, currentUserSid}.
    // Any workspace shared with another user, group, broad App Package, or
    // foreign AppContainer MUST fail closed unless machine-wide
    // %ProgramData%\UnitFlow\grants is provisioned by an admin.
    static bool IsStrictlySingleUserWorkspace(string workspacePath, SecurityIdentifier currentUserSid) {
      if (String.IsNullOrEmpty(workspacePath) || currentUserSid == null) return false;
      if (IsBroadUntrustedPrincipal(currentUserSid)) return false;
      string cursor;
      try {
        cursor = PreserveExactFullPath(workspacePath);
      } catch (Exception) {
        return false;
      }
      List<SecurityIdentifier> trackedOwnAppContainerSids =
        CollectTrackedOwnAppContainerSids(workspacePath, currentUserSid);
      bool isTarget = true;
      for (int depth = 0; depth < 256 && !String.IsNullOrEmpty(cursor); ++depth) {
        using (SafeFileHandle handle = CreateFileW(
          cursor,
          READ_CONTROL | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero)) {
          if (handle.IsInvalid) return false;
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) return false;
          if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
          IntPtr ownerPtr, group, daclPtr, sacl, sd;
          uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            out ownerPtr, out group, out daclPtr, out sacl, out sd);
          if (err != 0) return false;
          try {
            if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
            var ownerSid = new SecurityIdentifier(ownerPtr);
            if (isTarget) {
              if (!ownerSid.Equals(currentUserSid)) return false;
            } else {
              if (!IsAdminOrSystemSid(ownerSid) && !ownerSid.Equals(currentUserSid)) return false;
            }
            if (daclPtr == IntPtr.Zero) return false;
            if (!IsStrictlySingleUserDacl(daclPtr, currentUserSid, isTarget ? trackedOwnAppContainerSids : null)) return false;
            ushort control; uint revision;
            if (!GetSecurityDescriptorControl(sd, out control, out revision)) return false;
            if ((control & SE_DACL_PROTECTED) != 0) {
              return true;
            }
          } finally {
            if (sd != IntPtr.Zero) LocalFree(sd);
          }
        }
        isTarget = false;
        string parent = Path.GetDirectoryName(cursor);
        if (String.IsNullOrEmpty(parent) || String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) {
          break;
        }
        cursor = parent;
      }
      return false;
    }

    // [DSH R10 P2 #16 + DSH R11 #15 + OC R9 #16] Multi-user safe grants directory resolution:
    // 1. Prefer verified admin/SYSTEM-owned %ProgramData%\UnitFlow\grants for all users.
    // 2. Otherwise (fresh non-admin install OR another user squatted %ProgramData%):
    //    - For self-owned workspaces, first sweep stale per-user .acl recovery
    //      journals owned by CurrentUserSid() to clear any stranded AppContainer
    //      SIDs from interrupted runs.
    //    - Allow per-user UserGrantsDirectory() ONLY when the workspace is BOTH
    //      self-owned (workspaceOwner.Equals(CurrentUserSid())) AND strictly
    //      single-user (IsStrictlySingleUserWorkspace — protected boundary and
    //      ZERO Allow ACEs outside {SYSTEM, Administrators, currentUserSid} plus
    //      verified tracked own UnitFlow AppContainer SIDs)!
    //    - For ANY cross-account launch OR ANY workspace shared with another
    //      user, group, broad App Package, or foreign AppContainer, FAIL CLOSED
    //      requiring administrator provisioning of %ProgramData%\UnitFlow\grants!
    static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      string sharedDir = null;
      Exception sharedFailure = null;
      try {
        sharedDir = EnsureSharedGrantsDir(programData);
      } catch (IOException e) {
        sharedFailure = e;
      } catch (UnauthorizedAccessException e) {
        sharedFailure = e;
      }
      if (!String.IsNullOrEmpty(sharedDir)) {
        return sharedDir;
      }
      string detail = sharedFailure != null
        ? sharedFailure.Message
        : "machine-wide %ProgramData%\\UnitFlow\\grants has not been provisioned by an administrator";
      SecurityIdentifier currentUserSid = CurrentUserSid();
      SecurityIdentifier workspaceOwner = GetOwnerSid(workspacePath);
      if (workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid)) {
        ReconcileOwnStaleUserJournalsBeforeSingleUserCheck(currentUserSid);
      }
      if (IsStrictlySingleUserWorkspace(workspacePath, currentUserSid)) {
        if (workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid)) {
          return UserGrantsDirectory();
        }
      }
      if (workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid)) {
        throw new IOException(
          "Shared or multi-user workspace launch requires an administrator-provisioned " +
          "shared grants directory (%ProgramData%\\UnitFlow\\grants) because the workspace DACL " +
          "permits principals outside {SYSTEM, Administrators, currentUser}: " + detail,
          sharedFailure);
      }
      throw new IOException(
        "Cross-account workspace launch requires an administrator-provisioned " +
        "shared grants directory (%ProgramData%\\UnitFlow\\grants) to prevent hidden " +
        "per-user holder records across accounts" +
        (needsIntegrityLabelLock ? " and split Mandatory Integrity Label holder counts" : "") +
        ": " + detail,
        sharedFailure);
    }

    static bool SameDirectoryPath(string a, string b) {
      if (String.IsNullOrEmpty(a) || String.IsNullOrEmpty(b)) return false;
      string fidA;
      string fidB;
      if (TryGetNtfsFileIdentity(a, out fidA) && TryGetNtfsFileIdentity(b, out fidB)) {
        return String.Equals(fidA, fidB, StringComparison.Ordinal);
      }
      return String.Equals(CanonicalTargetPath(a), CanonicalTargetPath(b), StringComparison.Ordinal);
    }

    static string CanonicalAdminSharedGrantsDirPath() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      if (String.IsNullOrEmpty(programData)) return null;
      return Path.Combine(Path.Combine(programData, "UnitFlow"), "grants");
    }

    static string CanonicalUserGrantsDirPath() {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid == null) return null;
      string userSid = currentUserSid.Value;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      if (!String.IsNullOrEmpty(localAppData)) {
        return Path.Combine(Path.Combine(Path.Combine(localAppData, "UnitFlow"), "grants"), userSid);
      }
      return Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
    }

    // [OC R11 #2] Probe a grant directory via pinned CreateFileW (ZERO
    // Directory.Exists!). Returns false ONLY on ERROR_FILE_NOT_FOUND (2) /
    // ERROR_PATH_NOT_FOUND (3); propagates ERROR_ACCESS_DENIED (5) as
    // UnauthorizedAccessException and other Win32 errors as IOException so
    // unreadable peer directories NEVER disappear and cause false 0-holder
    // restoration!
    static bool TryProbeExistingDirectoryPinned(string dir, out bool isReparseOrNonDir) {
      isReparseOrNonDir = false;
      if (String.IsNullOrEmpty(dir)) return false;
      using (SafeFileHandle handle = CreateFileW(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 2 || openErr == 3) return false;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting sandbox grants directory: " + dir);
          throw new IOException("Transient failure inspecting sandbox grants directory " + dir + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading sandbox grants directory attributes: " + dir);
          throw new IOException("Transient failure reading sandbox grants directory attributes on " + dir + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
          isReparseOrNonDir = true;
        }
        return true;
      }
    }

    // Non-creating read-only check for an existing, verified admin/SYSTEM-owned
    // %ProgramData%\UnitFlow\grants directory. Safe for standard users during
    // Acquire/Release/Sweep because it NEVER creates %ProgramData% directories.
    // [OC R11 #2] Uses pinned CreateFileW (ZERO Directory.Exists!): returns null
    // ONLY on genuine absence (2/3) or untrusted/squatted directory security;
    // propagates ERROR_ACCESS_DENIED (5) and transient I/O errors fail-closed!
    static string TryGetVerifiedAdminSharedGrantsDir() {
      string grantsDir = CanonicalAdminSharedGrantsDirPath();
      if (String.IsNullOrEmpty(grantsDir)) return null;
      string unitFlowDir = Path.GetDirectoryName(grantsDir);
      bool isReparseOrNonDir;
      if (!TryProbeExistingDirectoryPinned(grantsDir, out isReparseOrNonDir)) return null;
      if (isReparseOrNonDir) return null;
      try {
        EnsureDirNotReparse(unitFlowDir);
        if (!IsAdminOrSystemSid(GetOwnerSid(unitFlowDir))) return null;
        VerifySharedGrantsDirectorySecurity(grantsDir);
        return grantsDir;
      } catch (SharedGrantsDirMissingListDirectoryException) {
        return grantsDir;
      } catch (UntrustedGrantsDirectoryException) {
        return null;
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    // Like TryGetVerifiedAdminSharedGrantsDir(), plus verifies write access via
    // EnsureSharedGrantsDir() ONLY when %ProgramData%\UnitFlow\grants already
    // exists (never creating it as a non-admin).
    static string TryEnsureAdminSharedGrantsDir() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      if (String.IsNullOrEmpty(programData)) return null;
      string verified = TryGetVerifiedAdminSharedGrantsDir();
      if (String.IsNullOrEmpty(verified)) return null;
      try {
        return EnsureSharedGrantsDir(programData);
      } catch (SharedGrantsDirMissingListDirectoryException) {
        return null;
      } catch (UntrustedGrantsDirectoryException) {
        return null;
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static string TryGetExistingUserGrantsDir() {
      string dir = CanonicalUserGrantsDirPath();
      if (String.IsNullOrEmpty(dir)) return null;
      bool isReparseOrNonDir;
      if (!TryProbeExistingDirectoryPinned(dir, out isReparseOrNonDir)) return null;
      if (isReparseOrNonDir) return null;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      try {
        if (!String.IsNullOrEmpty(localAppData)) {
          string unitFlowDir = Path.Combine(localAppData, "UnitFlow");
          string grantsDir = Path.Combine(unitFlowDir, "grants");
          EnsureDirNotReparse(unitFlowDir);
          EnsureDirNotReparse(grantsDir);
        }
        VerifyUserGrantsDirectorySecurity(dir);
        return dir;
      } catch (UntrustedGrantsDirectoryException) {
        return null;
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static bool IsPerUserGrantsDirectory(string directory, string userDirectory) {
      if (String.IsNullOrEmpty(directory)) return false;
      string resolvedUserDir = !String.IsNullOrEmpty(userDirectory) ? userDirectory : CanonicalUserGrantsDirPath();
      return !String.IsNullOrEmpty(resolvedUserDir) && SameDirectoryPath(directory, resolvedUserDir);
    }

    static string Sha256Hex(string value) {
      using (var sha = SHA256.Create()) {
        byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
        var sb = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; ++i) sb.Append(bytes[i].ToString("x2"));
        return sb.ToString();
      }
    }

    sealed class PathHolder {
      public int Pid;
      public long StartTimeUtc;
      public string Id;
      public string SandboxSid;
      public int IdentityVersion;
    }

    sealed class SharedPathState {
      public string CanonicalPath;
      public string FileId;
      public string OriginalLabelSddl;
      public bool AppliedLowLabel;
      public bool WasNullDacl;
      public List<PathHolder> Holders = new List<PathHolder>();
    }

    static bool IsHolderAlive(PathHolder holder) {
      if (holder == null || holder.Pid <= 0) return false;
      using (var self = Process.GetCurrentProcess()) {
        if (holder.Pid == self.Id) return holder.StartTimeUtc == self.StartTime.ToUniversalTime().Ticks;
      }
      try {
        using (var proc = Process.GetProcessById(holder.Pid)) {
          if (proc.HasExited) return false;
          return proc.StartTime.ToUniversalTime().Ticks == holder.StartTimeUtc;
        }
      } catch (ArgumentException) {
        return false;
      } catch (InvalidOperationException) {
        return false;
      } catch (Win32Exception e) {
        // Process.GetProcessById found the PID in the active process table,
        // and ERROR_ACCESS_DENIED (5) indicates a live process owned by another
        // Windows account. Preserve its holder entry instead of prematurely
        // restoring Medium integrity while that account is still running.
        if (e.NativeErrorCode == 5) return true;
        return false;
      }
    }

    static string JsonEscape(string value) {
      if (value == null) return "null";
      var sb = new StringBuilder(value.Length + 2);
      sb.Append('"');
      for (int i = 0; i < value.Length; ++i) {
        char c = value[i];
        if (c == '"') sb.Append("\\\"");
        else if (c == '\\') sb.Append("\\\\");
        else if (c == '\b') sb.Append("\\b");
        else if (c == '\f') sb.Append("\\f");
        else if (c == '\n') sb.Append("\\n");
        else if (c == '\r') sb.Append("\\r");
        else if (c == '\t') sb.Append("\\t");
        else if (c < 0x20) sb.Append("\\u" + ((int)c).ToString("x4"));
        else sb.Append(c);
      }
      sb.Append('"');
      return sb.ToString();
    }

    static string SerializeSharedState(SharedPathState state, bool legacyCompat = false) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"canonicalPath\":").Append(JsonEscape(state.CanonicalPath != null ? state.CanonicalPath : "")).Append(",");
      if (!String.IsNullOrEmpty(state.FileId)) {
        sb.Append("\"fileId\":").Append(JsonEscape(state.FileId)).Append(",");
      }
      sb.Append("\"originalLabelSddl\":").Append(JsonEscape(state.OriginalLabelSddl != null ? state.OriginalLabelSddl : "")).Append(",");
      sb.Append("\"appliedLowLabel\":").Append(state.AppliedLowLabel ? "true" : "false").Append(",");
      sb.Append("\"wasNullDacl\":").Append(state.WasNullDacl ? "true" : "false").Append(",");
      sb.Append("\"holders\":[");
      for (int i = 0; i < state.Holders.Count; ++i) {
        if (i > 0) sb.Append(",");
        var h = state.Holders[i];
        sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
        if (!legacyCompat) {
          if (!String.IsNullOrEmpty(h.SandboxSid)) {
            sb.Append(",\"sandboxSid\":").Append(JsonEscape(h.SandboxSid));
          }
          if (h.IdentityVersion > 0) {
            sb.Append(",\"identityVersion\":").Append(h.IdentityVersion.ToString(CultureInfo.InvariantCulture));
          }
        }
        sb.Append("}");
      }
      sb.Append("]}");
      return sb.ToString();
    }

    // [OC R14 #9] Companion per-state-file explicit-SID sidecar (state-<hash>.sids.json)
    // preserving currently-live holders' explicit S-1-5-21-* / S-1-12-1-* restricted-token
    // SIDs that differ from TryDeriveRestrictedTokenSid(holder.Id) across NTFS
    // consolidation while keeping canonical state-<fid64>.json strictly 3-field
    // {pid, startTimeUtc, id} legacy JSON!
    const int SharedStateSidHintsSchemaVersion = 1;

    sealed class SharedStateSidHintEntry {
      public int Pid;
      public long StartTimeUtc;
      public string Id;
      public string Sid;
    }

    sealed class SharedStateSidHints {
      public int SchemaVersion;
      public string PathHash;
      public string FileId;
      public List<SharedStateSidHintEntry> Holders = new List<SharedStateSidHintEntry>();
    }

    static string GetSharedStateSidHintsPath(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return null;
      string dir = Path.GetDirectoryName(stateFile);
      string fileName = Path.GetFileName(stateFile);
      if (String.IsNullOrEmpty(fileName)) return null;
      if (!fileName.StartsWith("state-", StringComparison.Ordinal) ||
          !fileName.EndsWith(".json", StringComparison.Ordinal) ||
          fileName.EndsWith(".sids.json", StringComparison.Ordinal)) {
        return null;
      }
      string stem = fileName.Substring(0, fileName.Length - ".json".Length);
      string hintsName = stem + ".sids.json";
      return String.IsNullOrEmpty(dir) ? hintsName : Path.Combine(dir, hintsName);
    }

    static string ExtractStateHashFromFileName(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return null;
      string fileName = Path.GetFileName(stateFile);
      if (String.IsNullOrEmpty(fileName)) return null;
      if (!fileName.StartsWith("state-", StringComparison.Ordinal) ||
          !fileName.EndsWith(".json", StringComparison.Ordinal) ||
          fileName.EndsWith(".sids.json", StringComparison.Ordinal)) {
        return null;
      }
      string hash = fileName.Substring("state-".Length, fileName.Length - "state-".Length - ".json".Length);
      if (hash.Length != 64) return null;
      for (int i = 0; i < hash.Length; ++i) {
        char c = hash[i];
        bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!isHex) return null;
      }
      return hash.ToLowerInvariant();
    }

    static string TryGetNonDerivedExplicitSandboxSid(PathHolder holder) {
      if (holder == null || String.IsNullOrEmpty(holder.SandboxSid)) return null;
      if (!IsHolderAlive(holder)) return null;
      SecurityIdentifier explicitSid;
      try {
        explicitSid = new SecurityIdentifier(holder.SandboxSid);
      } catch (ArgumentException) {
        return null;
      }
      if (!IsDomainOrLocalAccountSid(explicitSid)) return null;
      if (IsUnitFlowProfileName(holder.Id)) {
        SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid(holder.Id);
        if (derivedSid != null && derivedSid.Equals(explicitSid)) {
          return null;
        }
      }
      return explicitSid.Value;
    }

    static SharedStateSidHints BuildSharedStateSidHints(string stateFile, SharedPathState state) {
      if (state == null || state.Holders == null || state.Holders.Count == 0) return null;
      string pathHash = ExtractStateHashFromFileName(stateFile);
      if (String.IsNullOrEmpty(pathHash)) return null;
      var hints = new SharedStateSidHints {
        SchemaVersion = SharedStateSidHintsSchemaVersion,
        PathHash = pathHash,
        FileId = state.FileId != null ? state.FileId : "",
      };
      var seenKeys = new Dictionary<string, bool>(StringComparer.Ordinal);
      for (int i = 0; i < state.Holders.Count; ++i) {
        PathHolder h = state.Holders[i];
        string explicitSid = TryGetNonDerivedExplicitSandboxSid(h);
        if (String.IsNullOrEmpty(explicitSid)) continue;
        string holderId = h.Id != null ? h.Id : "";
        string key = h.Pid.ToString(CultureInfo.InvariantCulture) + ":" +
          h.StartTimeUtc.ToString(CultureInfo.InvariantCulture) + ":" + holderId;
        if (seenKeys.ContainsKey(key)) continue;
        seenKeys[key] = true;
        hints.Holders.Add(new SharedStateSidHintEntry {
          Pid = h.Pid,
          StartTimeUtc = h.StartTimeUtc,
          Id = holderId,
          Sid = explicitSid,
        });
      }
      return hints;
    }

    static string SerializeSharedStateSidHints(SharedStateSidHints hints) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"schemaVersion\":").Append(hints.SchemaVersion.ToString(CultureInfo.InvariantCulture)).Append(",");
      sb.Append("\"pathHash\":").Append(JsonEscape(hints.PathHash != null ? hints.PathHash : "")).Append(",");
      sb.Append("\"fileId\":").Append(JsonEscape(hints.FileId != null ? hints.FileId : "")).Append(",");
      sb.Append("\"holders\":[");
      for (int i = 0; i < hints.Holders.Count; ++i) {
        if (i > 0) sb.Append(",");
        SharedStateSidHintEntry h = hints.Holders[i];
        sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
        sb.Append(",\"sid\":").Append(JsonEscape(h.Sid != null ? h.Sid : ""));
        sb.Append("}");
      }
      sb.Append("]}");
      return sb.ToString();
    }

    sealed class StagedJsonEnvelope {
      public string Marker;
      public string Base64Payload;
    }

    sealed class SimpleJsonParser {
      const char OpenBrace = (char)0x7b;
      const char CloseBrace = (char)0x7d;
      readonly string text;
      int pos;
      public SimpleJsonParser(string text) { this.text = text; this.pos = 0; }
      static bool IsHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      }
      void SkipWs() {
        while (pos < text.Length && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n')) pos++;
      }
      void Expect(char expected) {
        SkipWs();
        if (pos >= text.Length || text[pos] != expected) throw new IOException("Invalid JSON syntax");
        pos++;
      }
      public void ExpectEnd() {
        SkipWs();
        if (pos != text.Length) throw new IOException("Trailing data after JSON document");
      }
      public string ReadString() {
        SkipWs();
        if (pos >= text.Length || text[pos] != '"') throw new IOException("Expected JSON string");
        pos++;
        var sb = new StringBuilder();
        while (pos < text.Length) {
          char c = text[pos++];
          if (c == '"') return sb.ToString();
          if (c < 0x20) throw new IOException("Unescaped control character in JSON string");
          if (c == '\\') {
            if (pos >= text.Length) throw new IOException("Truncated JSON escape");
            char esc = text[pos++];
            if (esc == '"' || esc == '\\' || esc == '/') sb.Append(esc);
            else if (esc == 'b') sb.Append('\b');
            else if (esc == 'f') sb.Append('\f');
            else if (esc == 'n') sb.Append('\n');
            else if (esc == 'r') sb.Append('\r');
            else if (esc == 't') sb.Append('\t');
            else if (esc == 'u') {
              if (pos + 4 > text.Length) throw new IOException("Truncated unicode escape");
              for (int i = 0; i < 4; ++i) {
                if (!IsHexDigit(text[pos + i])) throw new IOException("Invalid unicode escape");
              }
              sb.Append((char)Convert.ToInt32(text.Substring(pos, 4), 16));
              pos += 4;
            } else throw new IOException("Unsupported JSON escape");
          } else sb.Append(c);
        }
        throw new IOException("Unterminated JSON string");
      }
      public bool ReadBool() {
        SkipWs();
        if (pos + 4 <= text.Length && text.Substring(pos, 4) == "true") { pos += 4; return true; }
        if (pos + 5 <= text.Length && text.Substring(pos, 5) == "false") { pos += 5; return false; }
        throw new IOException("Expected JSON boolean");
      }
      public long ReadInt64() {
        SkipWs();
        int start = pos;
        if (pos < text.Length && text[pos] == '-') pos++;
        while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        if (pos == start) throw new IOException("Expected JSON integer");
        return Int64.Parse(text.Substring(start, pos - start), CultureInfo.InvariantCulture);
      }
      void SkipNumber() {
        SkipWs();
        if (pos < text.Length && text[pos] == '-') pos++;
        if (pos >= text.Length) throw new IOException("Expected JSON number");
        if (text[pos] == '0') {
          pos++;
          if (pos < text.Length && text[pos] >= '0' && text[pos] <= '9')
            throw new IOException("Leading zero in JSON number");
        } else if (text[pos] >= '1' && text[pos] <= '9') {
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        } else {
          throw new IOException("Invalid JSON number");
        }
        if (pos < text.Length && text[pos] == '.') {
          pos++;
          int fracStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == fracStart) throw new IOException("Invalid JSON number fraction");
        }
        if (pos < text.Length && (text[pos] == 'e' || text[pos] == 'E')) {
          pos++;
          if (pos < text.Length && (text[pos] == '+' || text[pos] == '-')) pos++;
          int expStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == expStart) throw new IOException("Invalid JSON number exponent");
        }
      }
      void SkipValue(int depth) {
        if (depth > 64) throw new IOException("JSON nesting exceeds maximum depth");
        SkipWs();
        if (pos >= text.Length) throw new IOException("Unexpected end of JSON");
        char c = text[pos];
        if (c == '"') {
          ReadString();
          return;
        }
        if (c == OpenBrace) {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == CloseBrace) { pos++; return; }
          var seen = new HashSet<string>(StringComparer.Ordinal);
          while (true) {
            string key = ReadString();
            if (!seen.Add(key)) throw new IOException("Duplicate key in JSON object: " + key);
            Expect(':');
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            return;
          }
        }
        if (c == '[') {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == ']') { pos++; return; }
          while (true) {
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(']');
            return;
          }
        }
        if (c == 't') {
          if (pos + 4 <= text.Length && text.Substring(pos, 4) == "true") { pos += 4; return; }
          throw new IOException("Invalid JSON literal");
        }
        if (c == 'f') {
          if (pos + 5 <= text.Length && text.Substring(pos, 5) == "false") { pos += 5; return; }
          throw new IOException("Invalid JSON literal");
        }
        if (c == 'n') {
          if (pos + 4 <= text.Length && text.Substring(pos, 4) == "null") { pos += 4; return; }
          throw new IOException("Invalid JSON literal");
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
          SkipNumber();
          return;
        }
        throw new IOException("Unexpected JSON token");
      }
      public StagedJsonEnvelope ReadStagedJsonEnvelope() {
        Expect(OpenBrace);
        SkipWs();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string marker = null;
        string base64Payload = null;
        if (pos < text.Length && text[pos] == CloseBrace) {
          pos++;
        } else {
          while (true) {
            string key = ReadString();
            if (!seen.Add(key)) throw new IOException("Duplicate key in staged launcher JSON payload: " + key);
            Expect(':');
            if (key == "__unitflowStagedPayload") marker = ReadString();
            else if (key == "b") base64Payload = ReadString();
            else SkipValue(1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            break;
          }
        }
        ExpectEnd();
        if (!String.Equals(marker, "v1", StringComparison.Ordinal))
          throw new IOException("Invalid staged launcher JSON payload marker");
        if (String.IsNullOrEmpty(base64Payload))
          throw new IOException("Missing staged launcher JSON base64 payload");
        return new StagedJsonEnvelope { Marker = marker, Base64Payload = base64Payload };
      }
      PathHolder ReadHolder() {
        var holder = new PathHolder();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return holder; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "pid") holder.Pid = (int)ReadInt64();
          else if (key == "startTimeUtc") holder.StartTimeUtc = ReadInt64();
          else if (key == "id") holder.Id = ReadString();
          else if (key == "sandboxSid") holder.SandboxSid = ReadString();
          else if (key == "identityVersion") holder.IdentityVersion = (int)ReadInt64();
          else throw new IOException("Unknown holder field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return holder;
        }
      }
      public SharedPathState ReadState() {
        var state = new SharedPathState();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; ExpectEnd(); return state; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "canonicalPath") state.CanonicalPath = ReadString();
          else if (key == "fileId") state.FileId = ReadString();
          else if (key == "originalDaclSddl") ReadString(); // Ignore legacy field; DACL is never overwritten on release.
          else if (key == "originalLabelSddl") state.OriginalLabelSddl = ReadString();
          else if (key == "appliedLowLabel") state.AppliedLowLabel = ReadBool();
          else if (key == "wasNullDacl") state.WasNullDacl = ReadBool();
          else if (key == "holders") {
            Expect('[');
            SkipWs();
            if (pos < text.Length && text[pos] == ']') { pos++; }
            else {
              while (true) {
                state.Holders.Add(ReadHolder());
                SkipWs();
                if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                Expect(']');
                break;
              }
            }
          } else throw new IOException("Unknown shared state field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          ExpectEnd();
          return state;
        }
      }
      SharedStateSidHintEntry ReadSidHintEntry() {
        var entry = new SharedStateSidHintEntry();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return entry; }
        var seen = new Dictionary<string, bool>(StringComparer.Ordinal);
        while (true) {
          string key = ReadString();
          if (seen.ContainsKey(key)) throw new IOException("Duplicate SID hint holder field: " + key);
          seen[key] = true;
          Expect(':');
          if (key == "pid") entry.Pid = (int)ReadInt64();
          else if (key == "startTimeUtc") entry.StartTimeUtc = ReadInt64();
          else if (key == "id") entry.Id = ReadString();
          else if (key == "sid") entry.Sid = ReadString();
          else throw new IOException("Unknown SID hint holder field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return entry;
        }
      }
      public SharedStateSidHints ReadSidHints() {
        var hints = new SharedStateSidHints();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; ExpectEnd(); return hints; }
        var seen = new Dictionary<string, bool>(StringComparer.Ordinal);
        while (true) {
          string key = ReadString();
          if (seen.ContainsKey(key)) throw new IOException("Duplicate SID hints field: " + key);
          seen[key] = true;
          Expect(':');
          if (key == "schemaVersion") hints.SchemaVersion = (int)ReadInt64();
          else if (key == "pathHash") hints.PathHash = ReadString();
          else if (key == "fileId") hints.FileId = ReadString();
          else if (key == "holders") {
            Expect('[');
            SkipWs();
            if (pos < text.Length && text[pos] == ']') { pos++; }
            else {
              while (true) {
                hints.Holders.Add(ReadSidHintEntry());
                SkipWs();
                if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                Expect(']');
                break;
              }
            }
          } else throw new IOException("Unknown SID hints field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          ExpectEnd();
          return hints;
        }
      }
    }

    static SharedPathState LoadSharedState(string file, SecurityIdentifier workspaceOwnerSid) {
      return LoadSharedState(file, workspaceOwnerSid, null, null);
    }

    static SharedPathState LoadSharedState(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null) {
      bool perUserState = IsPerUserGrantsDirectory(Path.GetDirectoryName(file), null);
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      if (workspaceOwnerSid == null && String.IsNullOrEmpty(workspacePath) && !hasWorkspaceHandle) {
        // [DSH R10 P2 #15 + OC R8 P2 #15 + OC R8 P2 #16 + DSH R11 #5 + OC R9 #18 + OC R10 #4 + #5 + OC R11 #4 + Pi R12 #2 + #4]
        // Orphan sweep path on machine-wide %ProgramData%\UnitFlow\grants:
        // Open ONE pinned SafeFileHandle (FILE_FLAG_OPEN_REPARSE_POINT) so Phase 1
        // metadata/security verification, bounded UTF-8 reading (<= MAX_SHARED_STATE_BYTES),
        // Phase 2 workspace authorization (directly on pinned workspaceHandle via
        // OpenFileById across same-volume renames, drive-letter reassignments, and
        // junction-at-OldName replacements!), and post-read metadata/owner/content
        // verification ALL run on that exact pinned handle with ZERO unbounded whole-file reads!
        using (SafeFileHandle handle = OpenPinnedStateFile(file, GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES)) {
          ByHandleFileInformation preInfo;
          SecurityIdentifier preliminaryOwnerSid = VerifySharedStateHandlePreliminary(handle, out preInfo);
          string orphanRaw = ReadPinnedBoundedStateFile(handle, MAX_SHARED_STATE_BYTES);
          SharedPathState orphanState = new SimpleJsonParser(orphanRaw).ReadState();
          SafeFileHandle resolvedWorkspaceHandle = null;
          SecurityIdentifier resolvedWorkspaceOwner = null;
          string resolvedWorkspacePath = null;
          try {
            if (!String.IsNullOrEmpty(orphanState.FileId)) {
              string fileNameNoExt = Path.GetFileNameWithoutExtension(file);
              string expectedHash = (!String.IsNullOrEmpty(fileNameNoExt) && fileNameNoExt.StartsWith("state-", StringComparison.Ordinal))
                ? fileNameNoExt.Substring("state-".Length) : null;
              bool hashAlreadyMatched = String.IsNullOrEmpty(expectedHash) || expectedHash.Length != 64 ||
                MatchesOrphanStateHash(
                  expectedHash,
                  ComputeStateHashFromFileId(orphanState.FileId),
                  !String.IsNullOrEmpty(orphanState.CanonicalPath) ? ComputeFallbackPathHash(orphanState.CanonicalPath) : null,
                  orphanState.FileId);
              ByIdOpenStatus byIdStatus;
              if (TryResolvePinnedWorkspaceHandle(
                  orphanState.CanonicalPath, orphanState.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                  out resolvedWorkspaceHandle, out byIdStatus)) {
                resolvedWorkspaceOwner = GetHandleOwnerSid(resolvedWorkspaceHandle, orphanState.CanonicalPath);
                resolvedWorkspacePath = TryGetFinalPathName(resolvedWorkspaceHandle);
                if (!hashAlreadyMatched) {
                  // [OC R12 #14] On confirmed "NTFS", also allow the rolling-upgrade
                  // peer File-ID hash (legacy 64-bit FID: <-> 128-bit FID128:).
                  // ReFS returns null so ReFS remains strictly 128-bit ONLY!
                  string peerNtfsFileId;
                  string peerNtfsHash = TryGetHandleNtfsUpgradePeerFileId(resolvedWorkspaceHandle, orphanState.FileId, true, out peerNtfsFileId)
                    ? ComputeStateHashFromFileId(peerNtfsFileId) : null;
                  string liveFallbackHash = !String.IsNullOrEmpty(resolvedWorkspacePath)
                    ? ComputeFallbackPathHash(resolvedWorkspacePath)
                    : (!String.IsNullOrEmpty(orphanState.CanonicalPath) ? ComputeFallbackPathHash(orphanState.CanonicalPath) : null);
                  if (!MatchesOrphanStateHash(
                        expectedHash,
                        ComputeStateHashFromFileId(orphanState.FileId),
                        liveFallbackHash,
                        orphanState.FileId,
                        peerNtfsHash)) {
                    throw new UntrustedStateFileException("Shared sandbox state file identity hash mismatch for " + orphanState.CanonicalPath);
                  }
                }
              } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
                throw new IOException("Reparse point in sandbox target verifying shared sandbox state for File-ID " + orphanState.FileId);
              } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
                throw new IOException("Inconclusive or mismatched File-ID target verifying shared sandbox state for File-ID " + orphanState.FileId);
              } else if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                throw new IOException("Target NTFS volume unavailable verifying shared sandbox state for File-ID " + orphanState.FileId);
              } else if (!hashAlreadyMatched) {
                throw new UntrustedStateFileException("Shared sandbox state file identity hash mismatch for " + orphanState.CanonicalPath);
              }
            } else if (!String.IsNullOrEmpty(orphanState.CanonicalPath)) {
              string liveFileId;
              string liveLegacyNtfsFileId;
              bool hasLiveFileId = TryGetNtfsFileIdentities(orphanState.CanonicalPath, null, true, out liveFileId, out liveLegacyNtfsFileId);
              bool pathExists = hasLiveFileId;
              if (!pathExists) {
                try {
                  File.GetAttributes(orphanState.CanonicalPath);
                  pathExists = true;
                } catch (FileNotFoundException) {
                  pathExists = false;
                } catch (DirectoryNotFoundException) {
                  pathExists = false;
                } catch (ArgumentException) {
                  pathExists = false;
                } catch (NotSupportedException) {
                  pathExists = false;
                }
              }
              if (pathExists) {
                string livePrimaryHash = hasLiveFileId ? ComputeStateHashFromFileId(liveFileId) : ComputeFallbackPathHash(orphanState.CanonicalPath);
                string liveLegacyNtfsHash = !String.IsNullOrEmpty(liveLegacyNtfsFileId) ? ComputeStateHashFromFileId(liveLegacyNtfsFileId) : null;
                string liveFallbackHash = ComputeFallbackPathHash(orphanState.CanonicalPath);
                string fileNameNoExt = Path.GetFileNameWithoutExtension(file);
                if (!String.IsNullOrEmpty(fileNameNoExt) && fileNameNoExt.StartsWith("state-", StringComparison.Ordinal)) {
                  string expectedHash = fileNameNoExt.Substring("state-".Length);
                  if (expectedHash.Length == 64 &&
                      !MatchesOrphanStateHash(expectedHash, livePrimaryHash, liveFallbackHash, orphanState.FileId, liveLegacyNtfsHash)) {
                    throw new UntrustedStateFileException("Shared sandbox state file identity hash mismatch for " + orphanState.CanonicalPath);
                  }
                }
                resolvedWorkspacePath = orphanState.CanonicalPath;
                try {
                  resolvedWorkspaceOwner = GetPathOwnerSid(resolvedWorkspacePath);
                } catch (FileNotFoundException) {
                  resolvedWorkspacePath = null;
                  resolvedWorkspaceOwner = null;
                } catch (DirectoryNotFoundException) {
                  resolvedWorkspacePath = null;
                  resolvedWorkspaceOwner = null;
                }
              }
            }
            // Phase 2: enforce strict authorization of preliminaryOwnerSid & every
            // write/modify ACE on THAT SAME pinned handle against
            // TrustedStateSids(resolvedWorkspaceOwner) and
            // WorkspaceAuthorizesUserSidOnHandle(resolvedWorkspaceHandle, sid) /
            // WorkspaceAuthorizesUserSid(resolvedWorkspacePath, sid), and re-verify
            // metadata, owner, and bounded content did not change concurrently.
            SecurityIdentifier postOwnerSid;
            ByHandleFileInformation postInfo;
            VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
              handle, resolvedWorkspaceOwner, resolvedWorkspacePath, out postOwnerSid, out postInfo, perUserState, resolvedWorkspaceHandle);
            if (preliminaryOwnerSid == null || postOwnerSid == null || !postOwnerSid.Equals(preliminaryOwnerSid) ||
                postInfo.VolumeSerialNumber != preInfo.VolumeSerialNumber ||
                postInfo.FileIndexHigh != preInfo.FileIndexHigh ||
                postInfo.FileIndexLow != preInfo.FileIndexLow ||
                postInfo.NumberOfLinks != 1) {
              throw new IOException("Shared sandbox state file owner or metadata changed concurrently during verification: " + file);
            }
            string postRaw = ReadPinnedBoundedStateFile(handle, MAX_SHARED_STATE_BYTES);
            if (!String.Equals(postRaw, orphanRaw, StringComparison.Ordinal)) {
              throw new IOException("Shared sandbox state file changed concurrently during verification: " + file);
            }
            LoadAndApplySharedStateSidHints(file, orphanState, resolvedWorkspaceOwner, resolvedWorkspacePath, perUserState, resolvedWorkspaceHandle);
            return orphanState;
          } finally {
            if (resolvedWorkspaceHandle != null) resolvedWorkspaceHandle.Dispose();
          }
        }
      }
      if (workspaceOwnerSid == null) {
        if (hasWorkspaceHandle) {
          workspaceOwnerSid = GetHandleOwnerSid(workspaceHandle, workspacePath);
        } else if (!String.IsNullOrEmpty(workspacePath)) {
          workspaceOwnerSid = TryGetOwnerSidOrNullIfAbsent(workspacePath);
        }
      }
      SharedPathState loadedState;
      using (SafeFileHandle handle = OpenPinnedStateFile(file, GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        SecurityIdentifier preOwnerSid;
        ByHandleFileInformation preInfo;
        VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
          handle, workspaceOwnerSid, workspacePath, out preOwnerSid, out preInfo, perUserState, workspaceHandle);
        string raw = ReadPinnedBoundedStateFile(handle, MAX_SHARED_STATE_BYTES);
        SecurityIdentifier postOwnerSid;
        ByHandleFileInformation postInfo;
        VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
          handle, workspaceOwnerSid, workspacePath, out postOwnerSid, out postInfo, perUserState, workspaceHandle);
        if (preOwnerSid == null || postOwnerSid == null || !postOwnerSid.Equals(preOwnerSid) ||
            postInfo.VolumeSerialNumber != preInfo.VolumeSerialNumber ||
            postInfo.FileIndexHigh != preInfo.FileIndexHigh ||
            postInfo.FileIndexLow != preInfo.FileIndexLow ||
            postInfo.FileSizeHigh != preInfo.FileSizeHigh ||
            postInfo.FileSizeLow != preInfo.FileSizeLow ||
            postInfo.LastWriteTimeHigh != preInfo.LastWriteTimeHigh ||
            postInfo.LastWriteTimeLow != preInfo.LastWriteTimeLow ||
            postInfo.NumberOfLinks != 1) {
          throw new IOException("Shared sandbox state file owner or metadata changed concurrently during read: " + file);
        }
        loadedState = new SimpleJsonParser(raw).ReadState();
      }
      LoadAndApplySharedStateSidHints(file, loadedState, workspaceOwnerSid, workspacePath, perUserState, workspaceHandle);
      return loadedState;
    }

    // [OC R14 #9] Load & verify companion state-<hash>.sids.json on a pinned
    // handle (same owner/DACL/single-link/bounded-read guarantees as
    // LoadSharedState!), validating schemaVersion, pathHash, and fileId and
    // attaching explicit non-derived S-1-5-21-* / S-1-12-1-* SIDs strictly to
    // matching live holders (pid, startTimeUtc, id) already in state.Holders!
    static void LoadAndApplySharedStateSidHints(
        string stateFile,
        SharedPathState state,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        bool perUserState,
        SafeFileHandle workspaceHandle) {
      if (state == null || state.Holders == null || state.Holders.Count == 0) return;
      bool needsSidHints = false;
      for (int i = 0; i < state.Holders.Count; ++i) {
        PathHolder h = state.Holders[i];
        if (h != null && String.IsNullOrEmpty(h.SandboxSid) && IsHolderAlive(h)) {
          needsSidHints = true;
          break;
        }
      }
      if (!needsSidHints) return;
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      string expectedHash = ExtractStateHashFromFileName(stateFile);
      if (String.IsNullOrEmpty(expectedHash)) return;

      SharedStateSidHints hints;
      try {
        using (SafeFileHandle handle = OpenPinnedStateFile(hintsFile, GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES)) {
          SecurityIdentifier preOwnerSid;
          ByHandleFileInformation preInfo;
          VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
            handle, workspaceOwnerSid, workspacePath, out preOwnerSid, out preInfo, perUserState, workspaceHandle);
          string raw = ReadPinnedBoundedStateFile(handle, MAX_SHARED_STATE_BYTES);
          SecurityIdentifier postOwnerSid;
          ByHandleFileInformation postInfo;
          VerifyTrustedSharedStateFileAndGetAuthorizedWriters(
            handle, workspaceOwnerSid, workspacePath, out postOwnerSid, out postInfo, perUserState, workspaceHandle);
          if (preOwnerSid == null || postOwnerSid == null || !postOwnerSid.Equals(preOwnerSid) ||
              postInfo.VolumeSerialNumber != preInfo.VolumeSerialNumber ||
              postInfo.FileIndexHigh != preInfo.FileIndexHigh ||
              postInfo.FileIndexLow != preInfo.FileIndexLow ||
              postInfo.FileSizeHigh != preInfo.FileSizeHigh ||
              postInfo.FileSizeLow != preInfo.FileSizeLow ||
              postInfo.LastWriteTimeHigh != preInfo.LastWriteTimeHigh ||
              postInfo.LastWriteTimeLow != preInfo.LastWriteTimeLow ||
              postInfo.NumberOfLinks != 1) {
            throw new IOException("Shared sandbox state SID hints file owner or metadata changed concurrently during read: " + hintsFile);
          }
          hints = new SimpleJsonParser(raw).ReadSidHints();
        }
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      } catch (UntrustedStateFileException) {
        return;
      }

      if (hints == null || hints.SchemaVersion != SharedStateSidHintsSchemaVersion) return;
      if (String.IsNullOrEmpty(hints.PathHash) || !String.Equals(hints.PathHash, expectedHash, StringComparison.OrdinalIgnoreCase)) return;
      if (!String.IsNullOrEmpty(state.FileId)) {
        if (String.IsNullOrEmpty(hints.FileId) || !String.Equals(hints.FileId, state.FileId, StringComparison.Ordinal)) {
          return;
        }
      } else if (!String.IsNullOrEmpty(hints.FileId)) {
        return;
      }
      if (hints.Holders == null || hints.Holders.Count == 0) return;

      for (int i = 0; i < hints.Holders.Count; ++i) {
        SharedStateSidHintEntry entry = hints.Holders[i];
        if (entry == null || entry.Pid <= 0 || String.IsNullOrEmpty(entry.Sid)) continue;
        SecurityIdentifier parsedSid;
        try {
          parsedSid = new SecurityIdentifier(entry.Sid);
        } catch (ArgumentException) {
          continue;
        }
        if (!IsDomainOrLocalAccountSid(parsedSid)) continue;
        for (int j = 0; j < state.Holders.Count; ++j) {
          PathHolder h = state.Holders[j];
          if (h == null) continue;
          if (h.Pid != entry.Pid || h.StartTimeUtc != entry.StartTimeUtc) continue;
          string holderId = h.Id != null ? h.Id : "";
          string entryId = entry.Id != null ? entry.Id : "";
          if (!String.Equals(holderId, entryId, StringComparison.Ordinal)) continue;
          if (!IsHolderAlive(h)) continue;
          if (String.IsNullOrEmpty(h.SandboxSid)) {
            h.SandboxSid = parsedSid.Value;
          }
        }
      }
    }

    static void SaveSharedStateSidHintsFile(
        string stateFile,
        SharedStateSidHints hints,
        FileSecurity fileSecurity,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        SafeFileHandle workspaceHandle) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile) || hints == null) return;
      string hintsTmp = hintsFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
      byte[] hintsData = Encoding.UTF8.GetBytes(SerializeSharedStateSidHints(hints));
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      try {
        using (var stream = new FileStream(hintsTmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, fileSecurity)) {
          stream.Write(hintsData, 0, hintsData.Length);
          stream.Flush(true);
        }
        bool hintsExisted = true;
        try {
          if (hasWorkspaceHandle) {
            VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
          } else {
            VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath);
          }
        } catch (FileNotFoundException) {
          hintsExisted = false;
        } catch (DirectoryNotFoundException) {
          hintsExisted = false;
        }
        if (hintsExisted) {
          if (!MoveFileExW(hintsTmp, hintsFile, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            if (moveErr == 5)
              throw new UnauthorizedAccessException("Access denied atomically replacing shared sandbox state SID hints file: " + hintsFile);
            throw new IOException("Failed to atomically replace shared sandbox state SID hints file " + hintsFile + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        } else {
          if (!MoveFileExW(hintsTmp, hintsFile, MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            if (moveErr == 5)
              throw new UnauthorizedAccessException("Access denied atomically publishing shared sandbox state SID hints file: " + hintsFile);
            throw new IOException("Failed to atomically publish shared sandbox state SID hints file " + hintsFile + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        }
      } finally {
        try { DeleteStateFileDirect(hintsTmp); } catch {}
      }
    }

    static void CleanupStaleSharedStateSidHints(
        string stateFile,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        SafeFileHandle workspaceHandle) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      try {
        if (hasWorkspaceHandle) {
          VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
        } else {
          VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath);
        }
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      } catch (UntrustedStateFileException) {
        return;
      }
      DeleteStateFileDirect(hintsFile);
    }

    static void DeleteSharedStateSidHintsDirect(string stateFile) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      DeleteStateFileDirect(hintsFile);
    }

    static void TrySweepOrphanSidHintsFile(string directory, string hintsPath, string pathHash) {
      if (String.IsNullOrEmpty(directory) || String.IsNullOrEmpty(hintsPath) || String.IsNullOrEmpty(pathHash)) return;
      Serialized("Path-" + pathHash, delegate {
        string primaryStatePath = SharedStateFile(directory, pathHash);
        bool primaryAbsent = false;
        try {
          using (SafeFileHandle h = OpenPinnedStateFile(primaryStatePath, FILE_READ_ATTRIBUTES)) {
          }
        } catch (FileNotFoundException) {
          primaryAbsent = true;
        } catch (DirectoryNotFoundException) {
          primaryAbsent = true;
        } catch (UnauthorizedAccessException) {
          return;
        } catch (IOException) {
          return;
        }
        if (!primaryAbsent) return;
        try {
          DeleteStateFileDirect(hintsPath);
        } catch (UnauthorizedAccessException) {
        } catch (IOException) {
        }
      });
    }

    static void SaveSharedState(string file, SharedPathState state, SecurityIdentifier workspaceOwnerSid, bool perUserState, List<SecurityIdentifier> additionalAuthorizedWriters = null, SafeFileHandle workspaceHandle = null, bool legacyCompat = false) {
      string tmp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
      byte[] data = Encoding.UTF8.GetBytes(SerializeSharedState(state, legacyCompat));
      string workspacePath = state != null ? state.CanonicalPath : null;
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      List<SecurityIdentifier> preservedAuthorizedWriters = null;
      if (!perUserState) {
        try {
          preservedAuthorizedWriters = hasWorkspaceHandle
            ? VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, workspacePath, workspaceHandle)
            : VerifyTrustedSharedStateFileAndGetAuthorizedWriters(file, workspaceOwnerSid, workspacePath);
        } catch (FileNotFoundException) {
          preservedAuthorizedWriters = null;
        } catch (DirectoryNotFoundException) {
          preservedAuthorizedWriters = null;
        }
      }
      List<SecurityIdentifier> knownActiveSandboxSids = !perUserState
        ? CollectKnownActiveSandboxSids(state, workspacePath, state != null ? state.FileId : null)
        : null;
      FileSecurity fileSecurity = perUserState
        ? BuildPerUserStateFileSecurity()
        : BuildWorkspaceBoundStateFileSecurity(workspaceOwnerSid, true, knownActiveSandboxSids);
      if (!perUserState) {
        List<SecurityIdentifier> baseTrusted = TrustedStateSids(workspaceOwnerSid, true, knownActiveSandboxSids);
        var grantedSids = new List<SecurityIdentifier>();
        // [DSH R12 #9 + Pi R9 #8 + Pi R13 #3 + DSH R14 #8 + OC R12 #16] Non-owner
        // co-authorized writers (even if one previously owned the state file) MUST
        // receive strictly least-privilege AUTHORIZED_USER_STATE_FILE_RIGHTS (zero
        // WRITE_DAC/WRITE_OWNER/FullControl), and ONLY verified individual
        // SidTypeUser accounts are admitted. Skip verified active UnitFlow synthetic
        // restricted-token SIDs on ERROR_NONE_MAPPED (1332), while STILL propagating
        // transient LookupAccountSidW failures and ERROR_NONE_MAPPED on any unknown
        // S-1-5-21-* / S-1-12-1-* account SID fail-closed!
        if (preservedAuthorizedWriters != null) {
          for (int i = 0; i < preservedAuthorizedWriters.Count; ++i) {
            SecurityIdentifier writerSid = preservedAuthorizedWriters[i];
            if (writerSid == null || !IsIndividualUserSid(writerSid, true, knownActiveSandboxSids) ||
                IsSidInList(writerSid, baseTrusted) || IsSidInList(writerSid, grantedSids)) {
              continue;
            }
            grantedSids.Add(writerSid);
            fileSecurity.AddAccessRule(new FileSystemAccessRule(writerSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
          }
        }
        if (additionalAuthorizedWriters != null) {
          for (int i = 0; i < additionalAuthorizedWriters.Count; ++i) {
            SecurityIdentifier writerSid = additionalAuthorizedWriters[i];
            if (writerSid == null || !IsIndividualUserSid(writerSid, true, knownActiveSandboxSids) ||
                IsSidInList(writerSid, baseTrusted) || IsSidInList(writerSid, grantedSids)) {
              continue;
            }
            grantedSids.Add(writerSid);
            fileSecurity.AddAccessRule(new FileSystemAccessRule(writerSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
          }
        }
        // [Pi R8 P2 #14 + OC R11 #4 + OC R11 #10 + OC R12 #16] Enumerate all non-broad
        // individual user SIDs (SidTypeUser) explicitly authorized by the
        // workspace DACL (via pinned handle when available, or workspacePath)
        // and grant them least-privilege state-file access (Read|Write|Delete|
        // ReadPermissions|Synchronize — explicitly NO ChangePermissions/WRITE_DAC
        // and NO TakeOwnership/WRITE_OWNER) so authorized User B can join
        // seamlessly even when Owner A creates the machine-wide state file first!
        List<SecurityIdentifier> workspaceAuthorizedUsers = null;
        if (hasWorkspaceHandle) {
          workspaceAuthorizedUsers = GetWorkspaceAuthorizedUserSidsOnHandle(workspaceHandle, knownActiveSandboxSids);
        } else if (!String.IsNullOrEmpty(workspacePath)) {
          workspaceAuthorizedUsers = GetWorkspaceAuthorizedUserSids(workspacePath, knownActiveSandboxSids);
        }
        if (workspaceAuthorizedUsers != null) {
          for (int i = 0; i < workspaceAuthorizedUsers.Count; ++i) {
            SecurityIdentifier wsUserSid = workspaceAuthorizedUsers[i];
            if (wsUserSid != null &&
                !IsSidInList(wsUserSid, baseTrusted) &&
                !IsSidInList(wsUserSid, grantedSids)) {
              grantedSids.Add(wsUserSid);
              fileSecurity.AddAccessRule(new FileSystemAccessRule(wsUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
            }
          }
        }
      }
      // [OC R14 #9] When writing strictly 3-field legacyCompat NTFS state-<fid64>.json,
      // persist currently-live holders' non-derived explicit S-1-5-21-* / S-1-12-1-*
      // restricted-token SIDs into companion state-<fid64>.sids.json atomically
      // BEFORE publishing state-<fid64>.json (and BEFORE retiring any state-<fid128>.json).
      // When zero live non-derived explicit SIDs remain (or writing full v2 ReFS state),
      // delete any stale trusted .sids.json AFTER publishing the primary state file!
      SharedStateSidHints sidHints = legacyCompat ? BuildSharedStateSidHints(file, state) : null;
      bool hasSidHints = sidHints != null && sidHints.Holders.Count > 0;
      try {
        using (var stream = new FileStream(tmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, fileSecurity)) {
          stream.Write(data, 0, data.Length);
          stream.Flush(true);
        }
        bool destinationExisted = true;
        try {
          if (hasWorkspaceHandle) {
            VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath, workspaceHandle);
          } else {
            VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);
          }
        } catch (FileNotFoundException) {
          destinationExisted = false;
        } catch (DirectoryNotFoundException) {
          destinationExisted = false;
        }
        if (hasSidHints) {
          SaveSharedStateSidHintsFile(file, sidHints, fileSecurity, workspaceOwnerSid, workspacePath, workspaceHandle);
        }
        // [OC R10 #14 + Pi R8 P2 #14 + DSH R13 #6] Publish directly via atomic
        // MoveFileExW (NEVER ReplaceFileW, which preserves the destination's
        // OLD DACL and discards newly authorized User B's ACE!). MoveFileExW
        // atomically replaces destination WITH tmp's freshly built DACL
        // (preserving newly authorized User B's ACE AND OWNER RIGHTS S-1-3-4)
        // while working cleanly for both Owner A and non-owner B!
        if (destinationExisted) {
          if (!MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            if (moveErr == 5)
              throw new UnauthorizedAccessException("Access denied atomically replacing shared sandbox state file: " + file);
            throw new IOException("Failed to atomically replace shared sandbox state file " + file + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        } else {
          if (!MoveFileExW(tmp, file, MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            if (moveErr == 5)
              throw new UnauthorizedAccessException("Access denied atomically publishing shared sandbox state file: " + file);
            throw new IOException("Failed to atomically publish shared sandbox state file " + file + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        }
        if (!hasSidHints) {
          CleanupStaleSharedStateSidHints(file, workspaceOwnerSid, workspacePath, workspaceHandle);
        }
      } finally {
        try { DeleteStateFileDirect(tmp); } catch {}
      }
    }

    // [OC R11 #11] NEVER gate File.Delete(stateFile) behind File.Exists(...),
    // which returns false on ERROR_ACCESS_DENIED (5) or transient I/O errors
    // and lets teardown report success while leaving a completed state file on
    // disk eligible for replay! Call File.Delete directly, catching ONLY
    // FileNotFoundException / DirectoryNotFoundException and propagating
    // UnauthorizedAccessException / IOException fail-closed!
    static void DeleteStateFileDirect(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return;
      try {
        File.Delete(stateFile);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static string SharedStateFile(string sharedDirectory, string pathHash) {
      return Path.Combine(sharedDirectory, "state-" + pathHash + ".json");
    }

    sealed class LoadedPathState {
      public string Directory;
      public string FilePath;
      public SharedPathState State;
      public bool IsPerUser;
    }

    static bool IsLowIntegrityLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl)) return false;
      return sddl.IndexOf(";;;S-1-16-4096)", StringComparison.OrdinalIgnoreCase) >= 0 ||
             sddl.IndexOf(";;;LW)", StringComparison.OrdinalIgnoreCase) >= 0 ||
             String.Equals(sddl.Trim(), "S-1-16-4096", StringComparison.OrdinalIgnoreCase);
    }

    // [Pi R17 #4 & #5 + OC R13 #12] Match ONLY the exact non-inherited
    // inheritable Low Integrity label written by SetLowIntegrityLabel:
    //   S:(ML;OICI;NW;;;LW) — requires BOTH OI & CI flags (OICI/CIOI ONLY;
    //   NEVER empty flags "", OI-only, CI-only, or ID inherited), NW/0x1 rights
    //   ONLY, and LW / S-1-16-4096 trustee ONLY.
    static readonly Regex LauncherAppliedLowLabelSddlRegex = new Regex(
      @"\AS:(?:[A-Za-z]*)\(ML;(?:OICI|CIOI);(?:NW|0x1);;;(?:LW|S-1-16-4096)\)\z",
      RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    static bool IsLauncherAppliedLowIntegrityLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl)) return false;
      return LauncherAppliedLowLabelSddlRegex.IsMatch(sddl.Trim());
    }

    static List<PathHolder> MergeLiveHolders(List<PathHolder> primary, List<PathHolder> secondary, string excludeId) {
      var merged = new List<PathHolder>();
      var byId = new Dictionary<string, PathHolder>(StringComparer.Ordinal);
      var byKey = new Dictionary<string, PathHolder>(StringComparer.Ordinal);
      List<PathHolder>[] sources = new List<PathHolder>[] { primary, secondary };
      for (int s = 0; s < sources.Length; ++s) {
        List<PathHolder> source = sources[s];
        if (source == null) continue;
        for (int i = 0; i < source.Count; ++i) {
          PathHolder h = source[i];
          if (h == null) continue;
          if (!String.IsNullOrEmpty(excludeId) && String.Equals(h.Id, excludeId, StringComparison.Ordinal)) continue;
          if (!IsHolderAlive(h)) continue;
          PathHolder existing = null;
          if (!String.IsNullOrEmpty(h.Id)) {
            if (byId.TryGetValue(h.Id, out existing)) {
              if (h.IdentityVersion > existing.IdentityVersion) existing.IdentityVersion = h.IdentityVersion;
              if (!String.IsNullOrEmpty(h.SandboxSid) &&
                  (String.IsNullOrEmpty(existing.SandboxSid) ||
                   (String.IsNullOrEmpty(TryGetNonDerivedExplicitSandboxSid(existing)) &&
                    !String.IsNullOrEmpty(TryGetNonDerivedExplicitSandboxSid(h))))) {
                existing.SandboxSid = h.SandboxSid;
              }
              continue;
            }
          } else {
            string key = h.Pid.ToString(CultureInfo.InvariantCulture) + ":" + h.StartTimeUtc.ToString(CultureInfo.InvariantCulture);
            if (byKey.TryGetValue(key, out existing)) {
              if (h.IdentityVersion > existing.IdentityVersion) existing.IdentityVersion = h.IdentityVersion;
              if (!String.IsNullOrEmpty(h.SandboxSid) &&
                  (String.IsNullOrEmpty(existing.SandboxSid) ||
                   (String.IsNullOrEmpty(TryGetNonDerivedExplicitSandboxSid(existing)) &&
                    !String.IsNullOrEmpty(TryGetNonDerivedExplicitSandboxSid(h))))) {
                existing.SandboxSid = h.SandboxSid;
              }
              continue;
            }
          }
          var copy = new PathHolder {
            Pid = h.Pid,
            StartTimeUtc = h.StartTimeUtc,
            Id = h.Id,
            SandboxSid = h.SandboxSid,
            IdentityVersion = h.IdentityVersion,
          };
          if (!String.IsNullOrEmpty(copy.Id)) {
            byId[copy.Id] = copy;
          } else {
            string key = copy.Pid.ToString(CultureInfo.InvariantCulture) + ":" + copy.StartTimeUtc.ToString(CultureInfo.InvariantCulture);
            byKey[key] = copy;
          }
          merged.Add(copy);
        }
      }
      return merged;
    }

    static string PickLegacyNtfsFileId(string a, string b) {
      if (IsLegacyFileIdentityFormat(a)) return a;
      if (IsLegacyFileIdentityFormat(b)) return b;
      return null;
    }

    // [OC R13 #10] Single-file canonical state persistence & retirement for surviving
    // holders (Holders.Count > 0):
    // - On confirmed "NTFS" (hasLegacy == true, i.e. 64-bit NTFS File Reference Number
    //   "FID:<vol32>:<hi>:<lo>", guaranteed 100% unique on NTFS per MS-FSCC!):
    //   ALWAYS persist ONE SINGLE canonical state-<fid64>.json emitting legacy-compatible
    //   holder JSON readable by pre-upgrade binaries AND retire any stray intermediate
    //   128-bit state-<fid128>.json (plus any superseded peer/fallback files).
    //   Old and new binaries share ONE SINGLE state-<fid64>.json in BOTH old -> new
    //   AND new -> old launch orders with ZERO split and ZERO dual-file mirror drift!
    // - On confirmed "ReFS" (hasExt == true, hasLegacy == false):
    //   STRICTLY persist 128-bit state-<fid128>.json with full v2 holder schema
    //   (including SandboxSid for OC R12 #16) — NEVER 64-bit on ReFS!
    static void SaveRollingNtfsStateAndRetireSuperseded(
        string authDir,
        SharedPathState state,
        string extFileId,
        string legacyNtfsFileId,
        string fallbackFilePath,
        SecurityIdentifier workspaceOwner,
        bool isPerUser,
        List<SecurityIdentifier> extraWriters,
        SafeFileHandle workspaceHandle,
        List<string> candidateFilesToRetire) {
      var keepCanonicalPaths = new HashSet<string>(StringComparer.Ordinal);
      var toRetire = candidateFilesToRetire != null ? new List<string>(candidateFilesToRetire) : new List<string>();
      bool hasExt = IsExtendedFileIdentityFormat(extFileId);
      bool hasLegacy = IsLegacyFileIdentityFormat(legacyNtfsFileId);
      string extHash = hasExt ? ComputeStateHashFromFileId(extFileId) : null;
      string legacyHash = hasLegacy ? ComputeStateHashFromFileId(legacyNtfsFileId) : null;

      if (hasLegacy) {
        string legacyPath = SharedStateFile(authDir, legacyHash);
        state.FileId = legacyNtfsFileId;
        SaveSharedState(legacyPath, state, workspaceOwner, isPerUser, extraWriters, workspaceHandle, true);
        keepCanonicalPaths.Add(CanonicalTargetPath(legacyPath));
        if (hasExt && !String.Equals(extHash, legacyHash, StringComparison.OrdinalIgnoreCase)) {
          toRetire.Add(SharedStateFile(authDir, extHash));
        }
      } else if (hasExt) {
        string extPath = SharedStateFile(authDir, extHash);
        state.FileId = extFileId;
        SaveSharedState(extPath, state, workspaceOwner, isPerUser, extraWriters, workspaceHandle, false);
        keepCanonicalPaths.Add(CanonicalTargetPath(extPath));
      } else {
        string targetPath = fallbackFilePath;
        SaveSharedState(targetPath, state, workspaceOwner, isPerUser, extraWriters, workspaceHandle, false);
        keepCanonicalPaths.Add(CanonicalTargetPath(targetPath));
      }

      var retired = new HashSet<string>(StringComparer.Ordinal);
      for (int i = 0; i < toRetire.Count; ++i) {
        string cand = toRetire[i];
        if (String.IsNullOrEmpty(cand)) continue;
        string canonicalCand = CanonicalTargetPath(cand);
        if (!keepCanonicalPaths.Contains(canonicalCand) && retired.Add(canonicalCand)) {
          CleanupStaleSharedStateSidHints(cand, workspaceOwner, state != null ? state.CanonicalPath : null, workspaceHandle);
          DeleteStateFileDirect(cand);
        }
      }
    }

    // Select the authentic pre-Low OriginalLabelSddl when consolidating state
    // files across adminSharedDir, userDir, and NTFS peer/fallback records.
    // [OC R14 #2] Prefer ANY verified non-launcher-applied original label
    // (including non-inheritable S:(ML;;NW;;;LW), OI-only, CI-only, inherited ID,
    // Medium, High, or empty default) over the launcher-applied inheritable
    // S:(ML;OICI;NW;;;LW) captured mid-launch, regardless of whether it is on
    // primary or secondary!
    static string SelectConsolidatedOriginalLabel(SharedPathState primary, SharedPathState secondary) {
      if (primary == null && secondary == null) return "";
      if (primary == null) return secondary.OriginalLabelSddl != null ? secondary.OriginalLabelSddl : "";
      if (secondary == null) return primary.OriginalLabelSddl != null ? primary.OriginalLabelSddl : "";
      if (secondary.AppliedLowLabel && !primary.AppliedLowLabel) {
        return secondary.OriginalLabelSddl != null ? secondary.OriginalLabelSddl : "";
      }
      if (primary.AppliedLowLabel && !secondary.AppliedLowLabel) {
        return primary.OriginalLabelSddl != null ? primary.OriginalLabelSddl : "";
      }
      if (primary.AppliedLowLabel && secondary.AppliedLowLabel) {
        bool primaryIsLauncherLow = IsLauncherAppliedLowIntegrityLabelSddl(primary.OriginalLabelSddl);
        bool secondaryIsLauncherLow = IsLauncherAppliedLowIntegrityLabelSddl(secondary.OriginalLabelSddl);
        if (primaryIsLauncherLow && !secondaryIsLauncherLow) {
          return secondary.OriginalLabelSddl != null ? secondary.OriginalLabelSddl : "";
        }
        if (!primaryIsLauncherLow && secondaryIsLauncherLow) {
          return primary.OriginalLabelSddl != null ? primary.OriginalLabelSddl : "";
        }
        bool primaryIsLow = IsLowIntegrityLabelSddl(primary.OriginalLabelSddl);
        bool secondaryIsLow = IsLowIntegrityLabelSddl(secondary.OriginalLabelSddl);
        if (primaryIsLow && !secondaryIsLow) {
          return secondary.OriginalLabelSddl != null ? secondary.OriginalLabelSddl : "";
        }
        return primary.OriginalLabelSddl != null ? primary.OriginalLabelSddl : "";
      }
      return primary.OriginalLabelSddl != null ? primary.OriginalLabelSddl : "";
    }

    // [OC R11 #2] NEVER pre-filter peer grant directories with Directory.Exists,
    // which returns false on ERROR_ACCESS_DENIED (5) and hides live holders!
    // Return every non-empty candidate directory so callers always open
    // state-<hash>.json directly via pinned CreateFileW (OpenPinnedStateFile),
    // treating ONLY ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3) as
    // absent and propagating ERROR_ACCESS_DENIED (5) / I/O errors fail-closed!
    static List<string> CollectStateDirectories(string sharedDirectory, string userDirectory, bool discoverAdminDir) {
      var dirs = new List<string>();
      var seen = new HashSet<string>(StringComparer.Ordinal);
      string adminDir = null;
      if (!String.IsNullOrEmpty(sharedDirectory) && !IsPerUserGrantsDirectory(sharedDirectory, userDirectory)) {
        adminDir = sharedDirectory;
      } else if (discoverAdminDir) {
        adminDir = TryGetVerifiedAdminSharedGrantsDir();
      }
      string effectiveUserDir = !String.IsNullOrEmpty(userDirectory) ? userDirectory : TryGetExistingUserGrantsDir();
      string[] candidates = new string[] { adminDir, sharedDirectory, effectiveUserDir };
      for (int i = 0; i < candidates.Length; ++i) {
        string dir = candidates[i];
        if (String.IsNullOrEmpty(dir)) continue;
        string canonicalDir = CanonicalTargetPath(dir);
        if (seen.Add(canonicalDir)) dirs.Add(dir);
      }
      return dirs;
    }

    // Restore ONLY the Mandatory Integrity Label (LABEL_SECURITY_INFORMATION)
    // on the 1 -> 0 transition; NEVER overwrite the workspace DACL so unrelated
    // administrator ACL changes made during the workload are preserved intact.
    // [DSH R11 #5 + DSH R12 #3 + Pi R13 #1/#2/#4] Strictly require a non-empty
    // FileId before restoring any integrity label; delegate directly to
    // RestoreMandatoryLabel (which verifies FileId on a pinned handle and falls
    // back to OpenFileById / liveVolumeHintHandle when targetPath hits
    // ERROR_ACCESS_DENIED (5), 2/3, reparse, or File-ID mismatch) so an
    // unreadable replacement at oldPath NEVER blocks last-holder restoration!
    static void RestoreSharedPathOriginals(string targetPath, SharedPathState state, SafeFileHandle liveVolumeHintHandle = null) {
      if (state == null || !state.AppliedLowLabel) return;
      if (String.IsNullOrEmpty(state.FileId)) return;
      RestoreMandatoryLabel(targetPath, state.OriginalLabelSddl, state.FileId, liveVolumeHintHandle);
    }

    static List<PathHolder> PruneLiveHolders(List<PathHolder> holders, string excludeId) {
      var live = new List<PathHolder>();
      for (int i = 0; i < holders.Count; ++i) {
        PathHolder h = holders[i];
        if (!String.IsNullOrEmpty(excludeId) && h.Id == excludeId) continue;
        if (IsHolderAlive(h)) live.Add(h);
      }
      return live;
    }

    // [OC R9 #4 + OC R11 #4 + OC R12 #14] Load a matching fallback/legacy
    // pathname-keyed or confirmed-NTFS legacy 64-bit FID: state record. Treat
    // ONLY genuine absence (FileNotFoundException / DirectoryNotFoundException)
    // and explicit security/trust mismatches (UntrustedStateFileException) as
    // absent (null). ALWAYS propagate transient IOException (e.g. sharing
    // violation / disk I/O error) and UnauthorizedAccessException fail-closed!
    static SharedPathState TryLoadMatchingFallbackState(
        string fallbackFile,
        SecurityIdentifier workspaceOwner,
        string workspace,
        string liveFileId,
        string expectedFileId,
        string fallbackHash,
        SafeFileHandle workspaceHandle = null,
        string peerNtfsFileId = null) {
      if (String.IsNullOrEmpty(fallbackFile)) return null;
      SharedPathState fbState;
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      try {
        if (hasWorkspaceHandle) {
          fbState = LoadSharedState(fallbackFile, workspaceOwner, workspace, workspaceHandle);
        } else {
          fbState = workspaceOwner != null
            ? LoadSharedState(fallbackFile, workspaceOwner, workspace)
            : LoadSharedState(fallbackFile, null, null);
        }
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      } catch (UntrustedStateFileException) {
        return null;
      }
      if (fbState == null || String.IsNullOrEmpty(fbState.CanonicalPath)) return null;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        if (!String.IsNullOrEmpty(fbState.FileId) &&
            !FileIdMatchesLiveOrLegacyNtfs(fbState.FileId, expectedFileId, peerNtfsFileId)) {
          return null;
        }
        if (String.IsNullOrEmpty(fbState.FileId) && !String.IsNullOrEmpty(liveFileId) &&
            !FileIdMatchesLiveOrLegacyNtfs(liveFileId, expectedFileId, peerNtfsFileId)) {
          return null;
        }
      } else if (!String.IsNullOrEmpty(fbState.FileId) && !String.IsNullOrEmpty(liveFileId)) {
        if (!FileIdMatchesLiveOrLegacyNtfs(fbState.FileId, liveFileId, peerNtfsFileId)) {
          return null;
        }
      }
      bool matchedByLiveFileId = !String.IsNullOrEmpty(liveFileId) &&
        !String.IsNullOrEmpty(fbState.FileId) &&
        FileIdMatchesLiveOrLegacyNtfs(fbState.FileId, liveFileId, peerNtfsFileId);
      bool matchedByExpectedFileId = !String.IsNullOrEmpty(expectedFileId) &&
        !String.IsNullOrEmpty(fbState.FileId) &&
        FileIdMatchesLiveOrLegacyNtfs(fbState.FileId, expectedFileId, peerNtfsFileId);
      if (!matchedByLiveFileId && !matchedByExpectedFileId &&
          !SameTargetFileOrPath(fbState.CanonicalPath, workspace, fallbackHash, fbState.FileId)) {
        return null;
      }
      return fbState;
    }

    static bool MatchesCompanionState(
        SharedPathState candidate,
        SharedPathState anchor,
        string anchorTarget,
        string companionHash,
        string peerNtfsFileId = null) {
      if (candidate == null || String.IsNullOrEmpty(candidate.CanonicalPath)) return false;
      if (anchor != null && !String.IsNullOrEmpty(anchor.FileId) && !String.IsNullOrEmpty(candidate.FileId)) {
        return FileIdMatchesLiveOrLegacyNtfs(candidate.FileId, anchor.FileId, peerNtfsFileId);
      }
      if (anchor != null && !String.IsNullOrEmpty(anchor.FileId) &&
          String.IsNullOrEmpty(candidate.FileId) &&
          !String.IsNullOrEmpty(anchor.CanonicalPath) &&
          String.Equals(CanonicalTargetPath(candidate.CanonicalPath), CanonicalTargetPath(anchor.CanonicalPath), StringComparison.Ordinal)) {
        return true;
      }
      if (!String.IsNullOrEmpty(anchorTarget)) {
        string liveFid;
        string livePeerNtfsFid;
        if (TryGetNtfsFileIdentities(anchorTarget, null, true, out liveFid, out livePeerNtfsFid)) {
          string effectivePeer = !String.IsNullOrEmpty(peerNtfsFileId) ? peerNtfsFileId : livePeerNtfsFid;
          if (!String.IsNullOrEmpty(candidate.FileId) && !FileIdMatchesLiveOrLegacyNtfs(candidate.FileId, liveFid, effectivePeer)) {
            return false;
          }
          if (anchor != null && !String.IsNullOrEmpty(anchor.FileId) && !FileIdMatchesLiveOrLegacyNtfs(anchor.FileId, liveFid, effectivePeer)) {
            return false;
          }
        }
        return SameTargetFileOrPath(candidate.CanonicalPath, anchorTarget, companionHash, candidate.FileId);
      }
      return false;
    }

    static bool IsSharedStateNullDacl(string sharedDirectory, string userDirectory, string workspace, string expectedFileId = null, bool fileIdOnly = false) {
      if ((String.IsNullOrEmpty(sharedDirectory) && String.IsNullOrEmpty(userDirectory)) ||
          String.IsNullOrEmpty(workspace)) return false;
      if (fileIdOnly && String.IsNullOrEmpty(expectedFileId)) return false;
      string liveFileId = null;
      string peerNtfsFileId = null;
      bool hasLiveFileId = false;
      bool workspaceReplaced = false;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        try {
          hasLiveFileId = TryGetNtfsFileIdentities(workspace, expectedFileId, true, out liveFileId, out peerNtfsFileId);
          workspaceReplaced = hasLiveFileId && !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal);
        } catch (IOException) {
          hasLiveFileId = false;
        } catch (UnauthorizedAccessException) {
          hasLiveFileId = false;
        }
        if ((workspaceReplaced || !hasLiveFileId) && String.IsNullOrEmpty(peerNtfsFileId)) {
          try {
            SafeFileHandle peekHandle;
            ByIdOpenStatus peekStatus;
            if (TryOpenPinnedHandleByNtfsFileId(workspace, expectedFileId, FILE_READ_ATTRIBUTES, out peekHandle, out peekStatus)) {
              using (peekHandle) {
                TryGetHandleNtfsUpgradePeerFileId(peekHandle, expectedFileId, true, out peerNtfsFileId);
              }
            }
          } catch (IOException) {
          } catch (UnauthorizedAccessException) {
          }
        }
      } else {
        hasLiveFileId = TryGetNtfsFileIdentities(workspace, null, true, out liveFileId, out peerNtfsFileId);
        if (!hasLiveFileId) {
          try {
            File.GetAttributes(workspace);
          } catch (FileNotFoundException) {
            return false;
          } catch (DirectoryNotFoundException) {
            return false;
          }
        }
      }
      string pathHash;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        pathHash = ComputeStateHashFromFileId(expectedFileId);
      } else if (hasLiveFileId && !String.IsNullOrEmpty(liveFileId)) {
        pathHash = ComputeStateHashFromFileId(liveFileId);
      } else {
        pathHash = ComputeFallbackPathHash(workspace);
      }
      string peerNtfsHash = !String.IsNullOrEmpty(peerNtfsFileId) ? ComputeStateHashFromFileId(peerNtfsFileId) : null;
      bool hasDistinctPeerNtfs = !String.IsNullOrEmpty(peerNtfsHash) &&
        !String.Equals(peerNtfsHash, pathHash, StringComparison.OrdinalIgnoreCase);
      // [OC R12 #12/#13] When fileIdOnly == true (secondary targets), NEVER
      // compute or consult uppercased pathname fallbackHash (which collides
      // distinct NTFS case-sensitive siblings Jobs vs jobs)!
      string fallbackHash = fileIdOnly ? null : ComputeFallbackPathHash(workspace);
      bool hasDistinctFallback = !fileIdOnly && !String.IsNullOrEmpty(fallbackHash) &&
        !String.Equals(fallbackHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!hasDistinctPeerNtfs || !String.Equals(fallbackHash, peerNtfsHash, StringComparison.OrdinalIgnoreCase));
      bool wasNull = false;
      Action checkBody = delegate {
        List<string> dirs = CollectStateDirectories(sharedDirectory, userDirectory, true);
        if (dirs.Count == 0) return;
        SafeFileHandle pinnedWorkspaceHandle = null;
        try {
          SecurityIdentifier workspaceOwner = null;
          string effectiveWorkspacePath = workspace;
          string activePeerNtfsFileId = peerNtfsFileId;
          if (!String.IsNullOrEmpty(expectedFileId)) {
            ByIdOpenStatus byIdStatus;
            if (TryResolvePinnedWorkspaceHandle(workspace, expectedFileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                out pinnedWorkspaceHandle, out byIdStatus)) {
              workspaceOwner = GetHandleOwnerSid(pinnedWorkspaceHandle, workspace);
              string liveFinalPath = TryGetFinalPathName(pinnedWorkspaceHandle);
              if (!String.IsNullOrEmpty(liveFinalPath)) {
                effectiveWorkspacePath = liveFinalPath;
              }
              if (String.IsNullOrEmpty(activePeerNtfsFileId)) {
                TryGetHandleNtfsUpgradePeerFileId(pinnedWorkspaceHandle, expectedFileId, true, out activePeerNtfsFileId);
              }
            } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Reparse point in sandbox target checking shared NULL-DACL state for File-ID " + expectedFileId);
            } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("Inconclusive or mismatched File-ID target checking shared NULL-DACL state for File-ID " + expectedFileId);
            } else if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              throw new IOException("Target NTFS volume unavailable checking shared NULL-DACL state for File-ID " + expectedFileId);
            } else {
              return;
            }
          } else {
            workspaceOwner = GetOwnerSid(workspace);
          }
          for (int i = 0; i < dirs.Count; ++i) {
            string stateFile = SharedStateFile(dirs[i], pathHash);
            SharedPathState state = null;
            try {
              state = (pinnedWorkspaceHandle != null && !pinnedWorkspaceHandle.IsInvalid)
                ? LoadSharedState(stateFile, workspaceOwner, effectiveWorkspacePath, pinnedWorkspaceHandle)
                : LoadSharedState(stateFile, workspaceOwner, effectiveWorkspacePath);
            } catch (FileNotFoundException) {
              state = null;
            } catch (DirectoryNotFoundException) {
              state = null;
            }
            if (state != null) {
              bool matchedByLiveFileId = !workspaceReplaced && hasLiveFileId && !String.IsNullOrEmpty(state.FileId) &&
                FileIdMatchesLiveOrLegacyNtfs(state.FileId, liveFileId, activePeerNtfsFileId);
              bool matchedByExpectedFileId = !String.IsNullOrEmpty(expectedFileId) && !String.IsNullOrEmpty(state.FileId) &&
                FileIdMatchesLiveOrLegacyNtfs(state.FileId, expectedFileId, activePeerNtfsFileId);
              bool fidMatches = String.IsNullOrEmpty(state.FileId) || !hasLiveFileId || matchedByLiveFileId || matchedByExpectedFileId;
              if (state.WasNullDacl &&
                  (matchedByLiveFileId || matchedByExpectedFileId ||
                   (!fileIdOnly && fidMatches && !String.IsNullOrEmpty(state.CanonicalPath) &&
                    SameTargetFileOrPath(state.CanonicalPath, effectiveWorkspacePath, pathHash, state.FileId)))) {
                wasNull = true;
                return;
              }
            }
            if (hasDistinctPeerNtfs) {
              string peerFile = SharedStateFile(dirs[i], peerNtfsHash);
              SharedPathState peerState = TryLoadMatchingFallbackState(
                peerFile, workspaceOwner, effectiveWorkspacePath, liveFileId, expectedFileId, peerNtfsHash, pinnedWorkspaceHandle, activePeerNtfsFileId);
              if (peerState != null && peerState.WasNullDacl) {
                wasNull = true;
                return;
              }
            }
            if (hasDistinctFallback) {
              string fallbackFile = SharedStateFile(dirs[i], fallbackHash);
              SharedPathState fbState = TryLoadMatchingFallbackState(
                fallbackFile, workspaceOwner, effectiveWorkspacePath, liveFileId, expectedFileId, fallbackHash, pinnedWorkspaceHandle, activePeerNtfsFileId);
              if (fbState != null && fbState.WasNullDacl) {
                wasNull = true;
                return;
              }
            }
          }
        } finally {
          if (pinnedWorkspaceHandle != null) pinnedWorkspaceHandle.Dispose();
        }
      };
      var lockHashes = new List<string>();
      lockHashes.Add(pathHash);
      if (hasDistinctPeerNtfs) lockHashes.Add(peerNtfsHash);
      if (hasDistinctFallback) lockHashes.Add(fallbackHash);
      SerializedPathHashes(lockHashes, checkBody);
      return wasNull;
    }

    // OC R7 P1 #6 / Pi R6 #7 / Pi R7 P1 #8 / OC R8 P2 #16 / OC R9 #4 / OC R10 #6, #12 / DSH R13 #5 / OC R11 #2, #3, #11 / Pi R12 #1 / OC R12 #14, #16 / OC R13 #10 / DSH R16 #13:
    // Maintain ONE reference-counted shared state record keyed by the canonical
    // File-ID (64-bit NTFS FRN "FID:<vol32>:<hi>:<lo>" on confirmed "NTFS" —
    // shared identically by pre-upgrade & upgraded binaries in BOTH old->new and
    // new->old orders — and strictly 128-bit FILE_ID_INFO "FID128:..." on "ReFS")
    // under canonical Global\ per-path mutexes, unifying BOTH adminSharedDir
    // (%ProgramData%\UnitFlow\grants when verified admin-owned) AND userDir
    // (%LOCALAPPDATA%\UnitFlow\grants\<SID>), seamlessly adopting & retiring any
    // stray intermediate 128-bit NTFS file or legacy pathname-hash record,
    // verifying HandleMatchesExpectedFileIdentity on a pinned handle under the
    // lock (rejecting A -> B directory swaps fail-closed before registering any
    // holder!), NEVER lowering workspace integrity without a verified non-empty
    // File-ID, reading BOTH File-ID AND OriginalLabelSddl from pinned handles
    // (GetMandatoryLabelSddlPinned), NEVER gating peer discovery on
    // Directory.Exists or state-file deletion on File.Exists!
    static SharedPathState AcquirePathState(string sharedDirectory, string userDirectory, string workspace, string profile, bool setLabel, SecurityIdentifier sandboxSid = null, string expectedFileId = null) {
      string exactWorkspacePath = PreserveExactFullPath(workspace);
      string liveFileId;
      string peerNtfsFileId;
      bool hasLiveFileId = TryGetNtfsFileIdentities(workspace, expectedFileId, true, out liveFileId, out peerNtfsFileId);
      if (!String.IsNullOrEmpty(expectedFileId) &&
          (!hasLiveFileId || String.IsNullOrEmpty(liveFileId) || !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal))) {
        throw new IOException("Target NTFS/ReFS File-ID mismatch acquiring shared sandbox state on " + workspace);
      }
      if (setLabel && (!hasLiveFileId || String.IsNullOrEmpty(liveFileId))) {
        throw new IOException("Cannot lower workspace integrity to Low without a verified NTFS File-ID for " + workspace);
      }
      string pathHash = (hasLiveFileId && !String.IsNullOrEmpty(liveFileId))
        ? ComputeStateHashFromFileId(liveFileId)
        : ComputeFallbackPathHash(workspace);
      // [OC R13 #10] On confirmed "NTFS" volumes, liveFileId is canonical 64-bit
      // "FID:<vol32>:<hi>:<lo>" and peerNtfsFileId is 128-bit "FID128:..." so any
      // stray intermediate 128-bit NTFS state file is discovered, locked, merged
      // into state-<fid64>.json, and retired cleanly. On ReFS, liveFileId is
      // strictly 128-bit "FID128:..." and peerNtfsFileId is ALWAYS null!
      string peerNtfsHash = !String.IsNullOrEmpty(peerNtfsFileId)
        ? ComputeStateHashFromFileId(peerNtfsFileId)
        : null;
      bool hasDistinctPeerNtfs = !String.IsNullOrEmpty(peerNtfsHash) &&
        !String.Equals(peerNtfsHash, pathHash, StringComparison.OrdinalIgnoreCase);
      string fallbackHash = ComputeFallbackPathHash(workspace);
      bool hasDistinctFallback = !String.Equals(fallbackHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!hasDistinctPeerNtfs || !String.Equals(fallbackHash, peerNtfsHash, StringComparison.OrdinalIgnoreCase));
      SharedPathState result = null;
      Action acquireBody = delegate {
        SafeFileHandle pinnedWorkspaceHandle = null;
        try {
          SecurityIdentifier workspaceOwner;
          string pinnedExpectedFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : (hasLiveFileId ? liveFileId : null);
          if (!String.IsNullOrEmpty(pinnedExpectedFileId)) {
            pinnedWorkspaceHandle = CreateFileW(
              workspace,
              READ_CONTROL | FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
              IntPtr.Zero,
              OPEN_EXISTING,
              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
              IntPtr.Zero);
            if (pinnedWorkspaceHandle.IsInvalid) {
              int openErr = Marshal.GetLastWin32Error();
              pinnedWorkspaceHandle.Dispose();
              pinnedWorkspaceHandle = null;
              if (openErr == 5)
                throw new UnauthorizedAccessException("Access denied opening pinned handle acquiring shared sandbox state on " + workspace);
              throw new IOException("Target unavailable acquiring shared sandbox state on " + workspace + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
            }
            string pinnedLiveFileId;
            bool pinnedIsReparse;
            if (!HandleMatchesExpectedFileIdentity(pinnedWorkspaceHandle, pinnedExpectedFileId, out pinnedLiveFileId, out pinnedIsReparse, workspace)) {
              if (pinnedIsReparse)
                throw new IOException("Reparse point in sandbox grant");
              throw new IOException("Target NTFS/ReFS File-ID mismatch on pinned handle acquiring shared sandbox state on " + workspace);
            }
            workspaceOwner = GetHandleOwnerSid(pinnedWorkspaceHandle, workspace);
          } else {
            workspaceOwner = GetOwnerSid(workspace);
          }
          bool hasPinnedWorkspaceHandle = pinnedWorkspaceHandle != null && !pinnedWorkspaceHandle.IsInvalid;
          string effectiveUserDir = !String.IsNullOrEmpty(userDirectory) ? userDirectory : TryGetExistingUserGrantsDir();
          string primaryDir = sharedDirectory;
          string peerAdminDir = null;
          if (String.IsNullOrEmpty(primaryDir) || SameDirectoryPath(primaryDir, effectiveUserDir)) {
            string discoveredAdmin = TryEnsureAdminSharedGrantsDir();
            if (!String.IsNullOrEmpty(discoveredAdmin)) {
              primaryDir = discoveredAdmin;
            } else {
              peerAdminDir = TryGetVerifiedAdminSharedGrantsDir();
              if (String.IsNullOrEmpty(primaryDir)) {
                primaryDir = effectiveUserDir;
              }
            }
          }
          string secondaryDir = (!String.IsNullOrEmpty(effectiveUserDir) && !SameDirectoryPath(primaryDir, effectiveUserDir))
            ? effectiveUserDir
            : ((!String.IsNullOrEmpty(peerAdminDir) && !SameDirectoryPath(primaryDir, peerAdminDir)) ? peerAdminDir : null);
          bool primaryIsPerUser = IsPerUserGrantsDirectory(primaryDir, effectiveUserDir);
          string primaryStateFile = SharedStateFile(primaryDir, pathHash);
          string secondaryStateFile = !String.IsNullOrEmpty(secondaryDir) ? SharedStateFile(secondaryDir, pathHash) : null;

          bool primaryExisted = false;
          bool secondaryExisted = false;
          SharedPathState primaryState = null;
          SharedPathState secondaryState = null;
          var adoptedAuthorizedWriters = new List<SecurityIdentifier>();

          try {
            primaryState = hasPinnedWorkspaceHandle
              ? LoadSharedState(primaryStateFile, workspaceOwner, workspace, pinnedWorkspaceHandle)
              : LoadSharedState(primaryStateFile, workspaceOwner, workspace);
            primaryExisted = true;
          } catch (FileNotFoundException) {
            primaryExisted = false;
          } catch (DirectoryNotFoundException) {
            primaryExisted = false;
          }
          if (primaryExisted) {
            bool primaryMatchedByLiveFileId = hasLiveFileId && !String.IsNullOrEmpty(primaryState.FileId) &&
              FileIdMatchesLiveOrLegacyNtfs(primaryState.FileId, liveFileId, peerNtfsFileId);
            if ((!primaryMatchedByLiveFileId &&
                 (String.IsNullOrEmpty(primaryState.CanonicalPath) ||
                  !SameTargetFileOrPath(primaryState.CanonicalPath, workspace, pathHash, primaryState.FileId))) ||
                (hasLiveFileId && !String.IsNullOrEmpty(primaryState.FileId) &&
                 !FileIdMatchesLiveOrLegacyNtfs(primaryState.FileId, liveFileId, peerNtfsFileId))) {
              throw new IOException("Shared sandbox state canonical path mismatch for " + workspace);
            }
            primaryState.Holders = PruneLiveHolders(primaryState.Holders, profile);
          }
          if (!String.IsNullOrEmpty(secondaryStateFile)) {
            try {
              secondaryState = hasPinnedWorkspaceHandle
                ? LoadSharedState(secondaryStateFile, workspaceOwner, workspace, pinnedWorkspaceHandle)
                : LoadSharedState(secondaryStateFile, workspaceOwner, workspace);
              secondaryExisted = true;
            } catch (FileNotFoundException) {
              secondaryExisted = false;
            } catch (DirectoryNotFoundException) {
              secondaryExisted = false;
            }
          }
          if (secondaryExisted) {
            bool secondaryMatchedByLiveFileId = hasLiveFileId && !String.IsNullOrEmpty(secondaryState.FileId) &&
              FileIdMatchesLiveOrLegacyNtfs(secondaryState.FileId, liveFileId, peerNtfsFileId);
            if ((!secondaryMatchedByLiveFileId &&
                 (String.IsNullOrEmpty(secondaryState.CanonicalPath) ||
                  !SameTargetFileOrPath(secondaryState.CanonicalPath, workspace, pathHash, secondaryState.FileId))) ||
                (hasLiveFileId && !String.IsNullOrEmpty(secondaryState.FileId) &&
                 !FileIdMatchesLiveOrLegacyNtfs(secondaryState.FileId, liveFileId, peerNtfsFileId))) {
              throw new IOException("Shared sandbox state canonical path mismatch for " + workspace);
            }
            secondaryState.Holders = PruneLiveHolders(secondaryState.Holders, profile);
          }

          // [OC R8 P2 #16 + OC R9 #4 + OC R12 #14 + OC R13 #10] Check BOTH any
          // stray confirmed-NTFS peer state file (strictly NTFS ONLY, never ReFS!)
          // AND fallback/legacy uppercased pathname-hash state files in BOTH
          // primaryDir and secondaryDir, failing closed on any transient IOException /
          // UnauthorizedAccessException and consolidating into the single canonical record!
          var fallbackStates = new List<SharedPathState>();
          var fallbackFilesToRetire = new List<string>();
          var probeHashes = new List<string>();
          if (hasDistinctPeerNtfs) probeHashes.Add(peerNtfsHash);
          if (hasDistinctFallback) probeHashes.Add(fallbackHash);
          if (probeHashes.Count > 0) {
            string[] fbDirs = !String.IsNullOrEmpty(secondaryDir)
              ? new string[] { primaryDir, secondaryDir }
              : new string[] { primaryDir };
            for (int hIdx = 0; hIdx < probeHashes.Count; ++hIdx) {
              string probeHash = probeHashes[hIdx];
              for (int d = 0; d < fbDirs.Length; ++d) {
                if (String.IsNullOrEmpty(fbDirs[d])) continue;
                string fbFile = SharedStateFile(fbDirs[d], probeHash);
                SharedPathState fbState = TryLoadMatchingFallbackState(
                  fbFile, workspaceOwner, workspace, liveFileId, expectedFileId, probeHash, pinnedWorkspaceHandle, peerNtfsFileId);
                if (fbState != null) {
                  if (!primaryIsPerUser && !IsPerUserGrantsDirectory(fbDirs[d], effectiveUserDir)) {
                    CollectAuthorizedWritersFromFile(fbFile, workspaceOwner, workspace, adoptedAuthorizedWriters, pinnedWorkspaceHandle);
                  }
                  fbState.Holders = PruneLiveHolders(fbState.Holders, profile);
                  fallbackStates.Add(fbState);
                  fallbackFilesToRetire.Add(fbFile);
                }
              }
            }
          }

          SharedPathState state;
          if (!primaryExisted && !secondaryExisted && fallbackStates.Count == 0) {
            state = new SharedPathState { CanonicalPath = exactWorkspacePath, FileId = hasLiveFileId ? liveFileId : "" };
            state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, pinnedExpectedFileId);
            state.AppliedLowLabel = false;
            if (hasPinnedWorkspaceHandle) {
              state.WasNullDacl = IsNullDaclOnHandle(pinnedWorkspaceHandle, workspace);
            } else {
              state.WasNullDacl = IsNullDacl(workspace);
            }
          } else if (primaryExisted && !secondaryExisted && fallbackStates.Count == 0) {
            state = primaryState;
            state.CanonicalPath = exactWorkspacePath;
            if (hasLiveFileId && !String.IsNullOrEmpty(liveFileId)) {
              if (String.IsNullOrEmpty(state.FileId)) {
                // [DSH R13 #5] Clear unverified pre-File-ID label before binding liveFileId.
                state.OriginalLabelSddl = null;
                state.AppliedLowLabel = false;
              }
              state.FileId = liveFileId;
            }
            if (state.Holders.Count == 0 && !state.AppliedLowLabel) {
              state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, pinnedExpectedFileId);
              state.WasNullDacl = hasPinnedWorkspaceHandle
                ? IsNullDaclOnHandle(pinnedWorkspaceHandle, workspace)
                : IsNullDacl(workspace);
            } else if (setLabel && !state.AppliedLowLabel) {
              state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, pinnedExpectedFileId);
            }
          } else {
            if (primaryState != null && String.IsNullOrEmpty(primaryState.FileId)) {
              primaryState.OriginalLabelSddl = null;
              primaryState.AppliedLowLabel = false;
            }
            if (secondaryState != null && String.IsNullOrEmpty(secondaryState.FileId)) {
              secondaryState.OriginalLabelSddl = null;
              secondaryState.AppliedLowLabel = false;
            }
            bool appliedLow = (primaryState != null && primaryState.AppliedLowLabel) ||
              (secondaryState != null && secondaryState.AppliedLowLabel);
            bool wasNull = (primaryState != null && primaryState.WasNullDacl) ||
              (secondaryState != null && secondaryState.WasNullDacl);
            List<PathHolder> mergedHolders = MergeLiveHolders(
              primaryState != null ? primaryState.Holders : null,
              secondaryState != null ? secondaryState.Holders : null,
              profile);
            string originalLabel = (primaryState != null || secondaryState != null)
              ? SelectConsolidatedOriginalLabel(primaryState, secondaryState)
              : null;
            if (!appliedLow) {
              originalLabel = null;
            }
            SharedPathState labelCarrier = (primaryState != null && !String.IsNullOrEmpty(primaryState.FileId)) ||
                (secondaryState != null && !String.IsNullOrEmpty(secondaryState.FileId))
              ? new SharedPathState {
                  CanonicalPath = exactWorkspacePath,
                  FileId = (primaryState != null && !String.IsNullOrEmpty(primaryState.FileId))
                    ? primaryState.FileId
                    : (secondaryState != null && !String.IsNullOrEmpty(secondaryState.FileId) ? secondaryState.FileId : ""),
                  OriginalLabelSddl = originalLabel,
                  AppliedLowLabel = appliedLow,
                  WasNullDacl = wasNull,
                }
              : null;
            for (int f = 0; f < fallbackStates.Count; ++f) {
              SharedPathState fb = fallbackStates[f];
              mergedHolders = MergeLiveHolders(mergedHolders, fb.Holders, profile);
              if (fb.WasNullDacl) wasNull = true;
              // [DSH R13 #5 + Pi R11 #3 + OC R12 #14 + OC R13 #10] Never promote an
              // unverified File-ID-less legacy record's OriginalLabelSddl/AppliedLowLabel
              // onto a File-ID-bound state; ONLY accept label metadata from records carrying
              // their OWN verified non-empty FileId matching liveFileId or confirmed-NTFS
              // peer peerNtfsFileId!
              if (String.IsNullOrEmpty(fb.FileId)) continue;
              if (hasLiveFileId && !FileIdMatchesLiveOrLegacyNtfs(fb.FileId, liveFileId, peerNtfsFileId)) continue;
              if (labelCarrier != null && !String.IsNullOrEmpty(labelCarrier.FileId) &&
                  !FileIdMatchesLiveOrLegacyNtfs(fb.FileId, labelCarrier.FileId, peerNtfsFileId) &&
                  !FileIdMatchesLiveOrLegacyNtfs(labelCarrier.FileId, fb.FileId, peerNtfsFileId)) continue;
              if (fb.AppliedLowLabel) appliedLow = true;
              if (labelCarrier == null) {
                labelCarrier = fb;
                originalLabel = fb.OriginalLabelSddl != null ? fb.OriginalLabelSddl : "";
              } else {
                originalLabel = SelectConsolidatedOriginalLabel(labelCarrier, fb);
                labelCarrier = new SharedPathState {
                  CanonicalPath = exactWorkspacePath,
                  FileId = PreferCanonicalFileId(labelCarrier.FileId, fb.FileId),
                  OriginalLabelSddl = originalLabel,
                  AppliedLowLabel = labelCarrier.AppliedLowLabel || fb.AppliedLowLabel,
                  WasNullDacl = labelCarrier.WasNullDacl || fb.WasNullDacl,
                };
              }
            }
            if (mergedHolders.Count == 0 && !appliedLow) {
              originalLabel = GetMandatoryLabelSddlPinned(workspace, pinnedExpectedFileId);
              wasNull = hasPinnedWorkspaceHandle
                ? IsNullDaclOnHandle(pinnedWorkspaceHandle, workspace)
                : IsNullDacl(workspace);
            } else if (setLabel && !appliedLow) {
              originalLabel = GetMandatoryLabelSddlPinned(workspace, pinnedExpectedFileId);
            }
            state = new SharedPathState {
              CanonicalPath = exactWorkspacePath,
              FileId = hasLiveFileId ? liveFileId : (labelCarrier != null && !String.IsNullOrEmpty(labelCarrier.FileId) ? labelCarrier.FileId : ""),
              OriginalLabelSddl = originalLabel,
              AppliedLowLabel = appliedLow,
              WasNullDacl = wasNull,
              Holders = mergedHolders,
            };
          }

          if (setLabel && String.IsNullOrEmpty(state.FileId)) {
            throw new IOException("Cannot persist Low Integrity state without a verified NTFS File-ID for " + workspace);
          }
          string acqExtFileId = PickExtendedFileId(state.FileId, peerNtfsFileId);
          string acqLegacyFileId = PickLegacyNtfsFileId(state.FileId, peerNtfsFileId);
          string acqCanonicalFileId = PreferCanonicalFileId(acqLegacyFileId, acqExtFileId);
          if (!String.IsNullOrEmpty(expectedFileId)) {
            string effectiveFinalFileId = !String.IsNullOrEmpty(acqCanonicalFileId) ? acqCanonicalFileId : state.FileId;
            if (!String.Equals(effectiveFinalFileId, expectedFileId, StringComparison.Ordinal)) {
              throw new IOException("Target NTFS/ReFS File-ID mismatch persisting shared sandbox state on " + workspace);
            }
          }
          int selfPid;
          long selfStartTicks;
          using (var self = Process.GetCurrentProcess()) {
            selfPid = self.Id;
            selfStartTicks = self.StartTime.ToUniversalTime().Ticks;
          }
          state.Holders.Add(new PathHolder {
            Pid = selfPid,
            StartTimeUtc = selfStartTicks,
            Id = profile,
            SandboxSid = (sandboxSid != null && IsDomainOrLocalAccountSid(sandboxSid)) ? sandboxSid.Value : null,
            IdentityVersion = CurrentIdentityVersion,
          });
          if (setLabel) state.AppliedLowLabel = true;
          var retireCandidates = new List<string>();
          if (secondaryExisted && !String.IsNullOrEmpty(secondaryStateFile)) {
            retireCandidates.Add(secondaryStateFile);
          }
          for (int f = 0; f < fallbackFilesToRetire.Count; ++f) {
            retireCandidates.Add(fallbackFilesToRetire[f]);
          }
          List<SecurityIdentifier> acquireWriters = (!primaryIsPerUser && adoptedAuthorizedWriters.Count > 0)
            ? adoptedAuthorizedWriters : null;
          SaveRollingNtfsStateAndRetireSuperseded(
            primaryDir, state, acqExtFileId, acqLegacyFileId, primaryStateFile,
            workspaceOwner, primaryIsPerUser, acquireWriters, pinnedWorkspaceHandle, retireCandidates);
          if (!String.IsNullOrEmpty(expectedFileId) && !String.Equals(state.FileId, expectedFileId, StringComparison.Ordinal)) {
            throw new IOException("Persisted shared sandbox state File-ID diverged from expectedFileId on " + workspace);
          }
          result = state;
        } finally {
          if (pinnedWorkspaceHandle != null) pinnedWorkspaceHandle.Dispose();
        }
      };
      var lockHashes = new List<string>();
      lockHashes.Add(pathHash);
      if (hasDistinctPeerNtfs) lockHashes.Add(peerNtfsHash);
      if (hasDistinctFallback) lockHashes.Add(fallbackHash);
      SerializedPathHashes(lockHashes, acquireBody);
      return result;
    }

    // [OC R12 #12 + OC R12 #13] Coordinate initially NULL-DACL secondary
    // directories (effectiveDenied & readPaths) strictly by File-ID across
    // overlapping launches so:
    // 1) Distinct NTFS case-sensitive siblings (Jobs vs jobs) NEVER collide via
    //    uppercased pathname hashes, and
    // 2) When Launch A (saw NULL DACL) exits before Launch B (saw Launch A's
    //    non-NULL DACL), Launch B has joined the File-ID-keyed shared state
    //    (WasNullDacl = true, active Holders = [A, B]) and cleanly restores the
    //    original NULL DACL as the last holder instead of writing an empty
    //    non-NULL DACL (Deny Everyone)!
    // Creates ZERO state files when the secondary target is not NULL-DACL and no
    // overlapping WasNullDacl shared state exists for its File-ID!
    static bool AcquireSecondaryNullDaclStateIfNeeded(
        string sharedDirectory,
        string userDirectory,
        string targetPath,
        string expectedFileId,
        string profile,
        SecurityIdentifier sandboxSid,
        bool registerHolder,
        out bool joinedSharedState) {
      joinedSharedState = false;
      if (String.IsNullOrEmpty(targetPath) || String.IsNullOrEmpty(expectedFileId)) return false;
      string exactTargetPath = PreserveExactFullPath(targetPath);
      string liveFileId;
      string peerNtfsFileId;
      if (!TryGetNtfsFileIdentities(targetPath, expectedFileId, true, out liveFileId, out peerNtfsFileId) ||
          String.IsNullOrEmpty(liveFileId) ||
          !String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
        throw new IOException("Secondary target NTFS/ReFS File-ID mismatch inspecting NULL-DACL state on " + targetPath);
      }
      string pathHash = ComputeStateHashFromFileId(expectedFileId);
      string peerNtfsHash = !String.IsNullOrEmpty(peerNtfsFileId)
        ? ComputeStateHashFromFileId(peerNtfsFileId)
        : null;
      bool hasDistinctPeerNtfs = !String.IsNullOrEmpty(peerNtfsHash) &&
        !String.Equals(peerNtfsHash, pathHash, StringComparison.OrdinalIgnoreCase);
      bool wasNullResult = false;
      bool joinedResult = false;
      Action body = delegate {
        using (SafeFileHandle pinnedHandle = CreateFileW(
          targetPath,
          READ_CONTROL | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero)) {
          if (pinnedHandle.IsInvalid) {
            int openErr = Marshal.GetLastWin32Error();
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied inspecting secondary target NULL-DACL state on " + targetPath);
            throw new IOException("Secondary target unavailable inspecting NULL-DACL state on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          string pinnedFileId;
          bool isReparse;
          if (!HandleMatchesExpectedFileIdentity(pinnedHandle, expectedFileId, out pinnedFileId, out isReparse, targetPath)) {
            if (isReparse)
              throw new IOException("Reparse point in sandbox grant");
            throw new IOException("Secondary target NTFS/ReFS File-ID mismatch on pinned handle inspecting NULL-DACL state on " + targetPath);
          }
          IntPtr ownerPtr, group, daclPtr, sacl, sd;
          uint secErr = GetSecurityInfo(pinnedHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            out ownerPtr, out group, out daclPtr, out sacl, out sd);
          if (secErr == 5)
            throw new UnauthorizedAccessException("Access denied reading security descriptor on secondary target " + targetPath);
          if (secErr != 0)
            throw new IOException("Failed to read security descriptor on secondary target " + targetPath + ": " + new Win32Exception((int)secErr).Message, new Win32Exception((int)secErr));
          SecurityIdentifier targetOwner;
          bool currentlyNullDacl;
          try {
            if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
              throw new IOException("Secondary target has no valid owner SID: " + targetPath);
            targetOwner = new SecurityIdentifier(ownerPtr);
            currentlyNullDacl = (daclPtr == IntPtr.Zero);
          } finally {
            if (sd != IntPtr.Zero) LocalFree(sd);
          }

          string effectiveUserDir = !String.IsNullOrEmpty(userDirectory) ? userDirectory : TryGetExistingUserGrantsDir();
          string primaryDir = sharedDirectory;
          string peerAdminDir = null;
          if (String.IsNullOrEmpty(primaryDir) || SameDirectoryPath(primaryDir, effectiveUserDir)) {
            string discoveredAdmin = TryEnsureAdminSharedGrantsDir();
            if (!String.IsNullOrEmpty(discoveredAdmin)) {
              primaryDir = discoveredAdmin;
            } else {
              peerAdminDir = TryGetVerifiedAdminSharedGrantsDir();
              if (String.IsNullOrEmpty(primaryDir)) {
                primaryDir = effectiveUserDir;
              }
            }
          }
          string secondaryDir = (!String.IsNullOrEmpty(effectiveUserDir) && !SameDirectoryPath(primaryDir, effectiveUserDir))
            ? effectiveUserDir
            : ((!String.IsNullOrEmpty(peerAdminDir) && !SameDirectoryPath(primaryDir, peerAdminDir)) ? peerAdminDir : null);
          bool primaryIsPerUser = IsPerUserGrantsDirectory(primaryDir, effectiveUserDir);
          string primaryStateFile = SharedStateFile(primaryDir, pathHash);

          var loadedStates = new List<SharedPathState>();
          var filesToRetire = new List<string>();
          var adoptedWriters = new List<SecurityIdentifier>();
          var probeDirs = new List<string>();
          if (!String.IsNullOrEmpty(primaryDir)) probeDirs.Add(primaryDir);
          if (!String.IsNullOrEmpty(secondaryDir)) probeDirs.Add(secondaryDir);
          var probeHashes = new List<string>();
          probeHashes.Add(pathHash);
          if (hasDistinctPeerNtfs) probeHashes.Add(peerNtfsHash);
          string canonicalPrimary = CanonicalTargetPath(primaryStateFile);

          for (int hIdx = 0; hIdx < probeHashes.Count; ++hIdx) {
            for (int d = 0; d < probeDirs.Count; ++d) {
              string stFile = SharedStateFile(probeDirs[d], probeHashes[hIdx]);
              SharedPathState st = null;
              try {
                st = LoadSharedState(stFile, targetOwner, exactTargetPath, pinnedHandle);
              } catch (FileNotFoundException) {
                st = null;
              } catch (DirectoryNotFoundException) {
                st = null;
              }
              if (st == null) continue;
              if (!String.IsNullOrEmpty(st.FileId) &&
                  !FileIdMatchesLiveOrLegacyNtfs(st.FileId, expectedFileId, peerNtfsFileId)) {
                throw new IOException("Shared secondary sandbox state File-ID mismatch for " + targetPath);
              }
              st.Holders = PruneLiveHolders(st.Holders, profile);
              loadedStates.Add(st);
              if (!String.Equals(CanonicalTargetPath(stFile), canonicalPrimary, StringComparison.Ordinal)) {
                if (!primaryIsPerUser && !IsPerUserGrantsDirectory(probeDirs[d], effectiveUserDir)) {
                  CollectAuthorizedWritersFromFile(stFile, targetOwner, exactTargetPath, adoptedWriters, pinnedHandle);
                }
                filesToRetire.Add(stFile);
              }
            }
          }

          bool existingWasNullDacl = false;
          for (int i = 0; i < loadedStates.Count; ++i) {
            if (loadedStates[i].WasNullDacl) {
              existingWasNullDacl = true;
              break;
            }
          }
          if (!currentlyNullDacl && !existingWasNullDacl) {
            wasNullResult = false;
            return;
          }
          wasNullResult = true;
          if (!registerHolder) {
            return;
          }

          var mergedHolders = new List<PathHolder>();
          bool preservedAppliedLow = false;
          SharedPathState labelCarrier = null;
          for (int i = 0; i < loadedStates.Count; ++i) {
            SharedPathState st = loadedStates[i];
            mergedHolders = MergeLiveHolders(mergedHolders, st.Holders, profile);
            if (!String.IsNullOrEmpty(st.FileId) &&
                FileIdMatchesLiveOrLegacyNtfs(st.FileId, expectedFileId, peerNtfsFileId) &&
                st.AppliedLowLabel) {
              preservedAppliedLow = true;
              if (labelCarrier == null) {
                labelCarrier = st;
              } else {
                string bestLabel = SelectConsolidatedOriginalLabel(labelCarrier, st);
                labelCarrier = new SharedPathState {
                  CanonicalPath = exactTargetPath,
                  FileId = expectedFileId,
                  OriginalLabelSddl = bestLabel,
                  AppliedLowLabel = true,
                  WasNullDacl = true,
                };
              }
            }
          }

          int selfPid;
          long selfStartTicks;
          using (var self = Process.GetCurrentProcess()) {
            selfPid = self.Id;
            selfStartTicks = self.StartTime.ToUniversalTime().Ticks;
          }
          mergedHolders.Add(new PathHolder {
            Pid = selfPid,
            StartTimeUtc = selfStartTicks,
            Id = profile,
            SandboxSid = (sandboxSid != null && IsDomainOrLocalAccountSid(sandboxSid)) ? sandboxSid.Value : null,
            IdentityVersion = CurrentIdentityVersion,
          });
          var stateToSave = new SharedPathState {
            CanonicalPath = exactTargetPath,
            FileId = expectedFileId,
            OriginalLabelSddl = (preservedAppliedLow && labelCarrier != null && labelCarrier.OriginalLabelSddl != null)
              ? labelCarrier.OriginalLabelSddl : "",
            AppliedLowLabel = preservedAppliedLow,
            WasNullDacl = true,
            Holders = mergedHolders,
          };
          string secExtFileId = PickExtendedFileId(expectedFileId, peerNtfsFileId);
          string secLegacyFileId = PickLegacyNtfsFileId(expectedFileId, peerNtfsFileId);
          string secCanonicalFileId = PreferCanonicalFileId(secLegacyFileId, secExtFileId);
          if (!String.Equals(stateToSave.FileId, expectedFileId, StringComparison.Ordinal) ||
              (!String.IsNullOrEmpty(secCanonicalFileId) && !String.Equals(secCanonicalFileId, expectedFileId, StringComparison.Ordinal))) {
            throw new IOException("Secondary target NTFS/ReFS File-ID mismatch persisting NULL-DACL state on " + targetPath);
          }
          SaveRollingNtfsStateAndRetireSuperseded(
            primaryDir, stateToSave, secExtFileId, secLegacyFileId, primaryStateFile,
            targetOwner, primaryIsPerUser, adoptedWriters, pinnedHandle, filesToRetire);
          if (!String.Equals(stateToSave.FileId, expectedFileId, StringComparison.Ordinal)) {
            throw new IOException("Secondary target persisted File-ID diverged from expectedFileId on " + targetPath);
          }
          joinedResult = true;
        }
      };
      var lockHashes = new List<string>();
      lockHashes.Add(pathHash);
      if (hasDistinctPeerNtfs) lockHashes.Add(peerNtfsHash);
      SerializedPathHashes(lockHashes, body);
      joinedSharedState = joinedResult;
      return wasNullResult;
    }

    static void ReleaseSecondaryNullDaclState(string sharedDirectory, string userDirectory, string targetPath, string profile, string expectedFileId) {
      if (String.IsNullOrEmpty(expectedFileId)) return;
      ReleasePathState(sharedDirectory, userDirectory, targetPath, profile, false, "", expectedFileId, true);
    }

    static void ReleasePathState(string sharedDirectory, string userDirectory, string workspace, string profile, bool legacyRestoreLabel, string legacyOriginalLabel, string expectedWorkspaceFileId = null, bool fileIdOnly = false) {
      if (fileIdOnly && String.IsNullOrEmpty(expectedWorkspaceFileId)) return;
      string exactWorkspacePath = PreserveExactFullPath(workspace);
      string liveFileId = null;
      string peerNtfsFileId = null;
      bool hasLiveFileId = false;
      bool workspacePathReparseOrDenied = false;
      if (!String.IsNullOrEmpty(expectedWorkspaceFileId)) {
        try {
          hasLiveFileId = TryGetNtfsFileIdentities(workspace, expectedWorkspaceFileId, true, out liveFileId, out peerNtfsFileId);
        } catch (IOException) {
          hasLiveFileId = false;
          workspacePathReparseOrDenied = true;
        } catch (UnauthorizedAccessException) {
          hasLiveFileId = false;
          workspacePathReparseOrDenied = true;
        }
      } else {
        hasLiveFileId = TryGetNtfsFileIdentities(workspace, null, true, out liveFileId, out peerNtfsFileId);
      }
      bool workspaceReplaced = !String.IsNullOrEmpty(expectedWorkspaceFileId) &&
        hasLiveFileId && !String.Equals(liveFileId, expectedWorkspaceFileId, StringComparison.Ordinal);
      if ((workspaceReplaced || !hasLiveFileId || workspacePathReparseOrDenied) &&
          !String.IsNullOrEmpty(expectedWorkspaceFileId) &&
          String.IsNullOrEmpty(peerNtfsFileId)) {
        try {
          SafeFileHandle peekHandle;
          ByIdOpenStatus peekStatus;
          if (TryOpenPinnedHandleByNtfsFileId(workspace, expectedWorkspaceFileId, FILE_READ_ATTRIBUTES, out peekHandle, out peekStatus)) {
            using (peekHandle) {
              TryGetHandleNtfsUpgradePeerFileId(peekHandle, expectedWorkspaceFileId, true, out peerNtfsFileId);
            }
          }
        } catch (IOException) {
        } catch (UnauthorizedAccessException) {
        }
      }
      // [OC R11 #3 + OC R12 #14] Derive pathHash DIRECTLY from already-verified
      // liveFileId (or persisted expectedWorkspaceFileId when renamed/missing/
      // replaced) via ComputeStateHashFromFileId, plus confirmed-NTFS rolling-
      // upgrade peerNtfsHash (ReFS stays strictly 128-bit ONLY!) — NEVER
      // re-querying the filesystem with non-strict ComputePathStateHash!
      string pathHash;
      if (workspaceReplaced || (!hasLiveFileId && !String.IsNullOrEmpty(expectedWorkspaceFileId))) {
        pathHash = ComputeStateHashFromFileId(expectedWorkspaceFileId);
      } else if (hasLiveFileId && !String.IsNullOrEmpty(liveFileId)) {
        pathHash = ComputeStateHashFromFileId(liveFileId);
      } else {
        pathHash = ComputeFallbackPathHash(workspace);
      }
      string peerNtfsHash = !String.IsNullOrEmpty(peerNtfsFileId) ? ComputeStateHashFromFileId(peerNtfsFileId) : null;
      bool hasDistinctPeerNtfs = !String.IsNullOrEmpty(peerNtfsHash) &&
        !String.Equals(peerNtfsHash, pathHash, StringComparison.OrdinalIgnoreCase);
      string fallbackHash = fileIdOnly ? null : ComputeFallbackPathHash(workspace);
      bool hasDistinctFallback = !fileIdOnly && !String.IsNullOrEmpty(fallbackHash) &&
        !String.Equals(fallbackHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!hasDistinctPeerNtfs || !String.Equals(fallbackHash, peerNtfsHash, StringComparison.OrdinalIgnoreCase));
      Action releaseBody = delegate {
        string effectiveUserDir = !String.IsNullOrEmpty(userDirectory) ? userDirectory : TryGetExistingUserGrantsDir();
        List<string> dirs = CollectStateDirectories(sharedDirectory, effectiveUserDir, true);
        SafeFileHandle resolvedWorkspaceHandle = null;
        bool haveByIdWorkspace = false;
        string resolvedLivePath = null;
        string activePeerNtfsFileId = peerNtfsFileId;
        try {
          SecurityIdentifier workspaceOwner = null;
          string validationWorkspacePath = workspace;
          if (!workspaceReplaced && hasLiveFileId && !workspacePathReparseOrDenied) {
            workspaceOwner = TryGetOwnerSidOrNullIfAbsent(workspace);
          }
          // [OC R11 #4 + Pi R12 #2 + OC R12 #15 + DSH R15 #5] When the original
          // pathname is missing, replaced, a junction, or access-denied, resolve
          // the live renamed directory via TryOpenPinnedHandleByNtfsFileId and
          // validate BOTH workspace owner AND authorized user B's ACE directly on
          // the pinned workspaceHandle (failing closed on BlockedReparse,
          // UnexpectedTarget, and VolumeUnavailable)!
          if ((workspaceReplaced || !hasLiveFileId || workspacePathReparseOrDenied || workspaceOwner == null) &&
              !String.IsNullOrEmpty(expectedWorkspaceFileId)) {
            ByIdOpenStatus byIdStatus;
            if (TryOpenPinnedHandleByNtfsFileId(
                workspace, expectedWorkspaceFileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                out resolvedWorkspaceHandle, out byIdStatus)) {
              haveByIdWorkspace = true;
              workspaceOwner = GetHandleOwnerSid(resolvedWorkspaceHandle, workspace);
              resolvedLivePath = TryGetFinalPathName(resolvedWorkspaceHandle);
              validationWorkspacePath = !String.IsNullOrEmpty(resolvedLivePath) ? resolvedLivePath : null;
              if (String.IsNullOrEmpty(activePeerNtfsFileId)) {
                TryGetHandleNtfsUpgradePeerFileId(resolvedWorkspaceHandle, expectedWorkspaceFileId, true, out activePeerNtfsFileId);
              }
            } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Reparse point in sandbox target during release for File-ID " + expectedWorkspaceFileId + "; preserving recovery state for retry");
            } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("Inconclusive or mismatched File-ID target during release for File-ID " + expectedWorkspaceFileId + "; preserving recovery state for retry");
            } else if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              throw new IOException("Target NTFS volume unavailable during release for File-ID " + expectedWorkspaceFileId + "; preserving recovery state for retry");
            } else {
              workspaceOwner = null;
              validationWorkspacePath = null;
            }
          }
          var loaded = new List<LoadedPathState>();
          var seenFiles = new HashSet<string>(StringComparer.Ordinal);
          for (int i = 0; i < dirs.Count; ++i) {
            string dir = dirs[i];
            string stateFile = SharedStateFile(dir, pathHash);
            if (seenFiles.Add(CanonicalTargetPath(stateFile))) {
              SharedPathState st = null;
              try {
                if (haveByIdWorkspace) {
                  st = LoadSharedState(stateFile, workspaceOwner, validationWorkspacePath, resolvedWorkspaceHandle);
                } else if (workspaceReplaced) {
                  st = LoadSharedState(stateFile, null, null);
                } else {
                  st = LoadSharedState(stateFile, workspaceOwner, validationWorkspacePath);
                }
              } catch (FileNotFoundException) {
                st = null;
              } catch (DirectoryNotFoundException) {
                st = null;
              }
              if (st != null) {
                bool matchedByLiveFileId = !workspaceReplaced && hasLiveFileId &&
                  !String.IsNullOrEmpty(st.FileId) &&
                  FileIdMatchesLiveOrLegacyNtfs(st.FileId, liveFileId, activePeerNtfsFileId);
                bool matchedByExpectedFileId = (!hasLiveFileId || workspaceReplaced || haveByIdWorkspace) &&
                  !String.IsNullOrEmpty(expectedWorkspaceFileId) &&
                  !String.IsNullOrEmpty(st.FileId) &&
                  FileIdMatchesLiveOrLegacyNtfs(st.FileId, expectedWorkspaceFileId, activePeerNtfsFileId);
                if (!workspaceReplaced && !matchedByLiveFileId && !matchedByExpectedFileId &&
                    !String.IsNullOrEmpty(st.CanonicalPath) &&
                    !SameTargetFileOrPath(st.CanonicalPath, !String.IsNullOrEmpty(resolvedLivePath) ? resolvedLivePath : workspace, pathHash, st.FileId)) {
                  throw new IOException("Shared sandbox state canonical path mismatch during release for " + workspace);
                }
                if (!workspaceReplaced && hasLiveFileId && !String.IsNullOrEmpty(st.FileId) &&
                    !FileIdMatchesLiveOrLegacyNtfs(st.FileId, liveFileId, activePeerNtfsFileId)) {
                  throw new IOException("Shared sandbox state File-ID mismatch during release for " + workspace);
                }
                if (workspaceReplaced && !String.IsNullOrEmpty(st.FileId) &&
                    !FileIdMatchesLiveOrLegacyNtfs(st.FileId, expectedWorkspaceFileId, activePeerNtfsFileId)) {
                  throw new IOException("Shared sandbox state File-ID mismatch during replaced-workspace release for " + workspace);
                }
                st.Holders = PruneLiveHolders(st.Holders, profile);
                loaded.Add(new LoadedPathState {
                  Directory = dir,
                  FilePath = stateFile,
                  State = st,
                  IsPerUser = IsPerUserGrantsDirectory(dir, effectiveUserDir),
                });
              }
            }
            if (hasDistinctPeerNtfs) {
              string peerFile = SharedStateFile(dir, peerNtfsHash);
              if (seenFiles.Add(CanonicalTargetPath(peerFile))) {
                SharedPathState peerState = TryLoadMatchingFallbackState(
                  peerFile,
                  haveByIdWorkspace ? workspaceOwner : (workspaceReplaced ? null : workspaceOwner),
                  haveByIdWorkspace ? validationWorkspacePath : workspace,
                  liveFileId,
                  expectedWorkspaceFileId,
                  peerNtfsHash,
                  resolvedWorkspaceHandle,
                  activePeerNtfsFileId);
                if (peerState != null) {
                  peerState.Holders = PruneLiveHolders(peerState.Holders, profile);
                  loaded.Add(new LoadedPathState {
                    Directory = dir,
                    FilePath = peerFile,
                    State = peerState,
                    IsPerUser = IsPerUserGrantsDirectory(dir, effectiveUserDir),
                  });
                }
              }
            }
            if (hasDistinctFallback) {
              string fallbackFile = SharedStateFile(dir, fallbackHash);
              if (seenFiles.Add(CanonicalTargetPath(fallbackFile))) {
                SharedPathState fbState = TryLoadMatchingFallbackState(
                  fallbackFile,
                  haveByIdWorkspace ? workspaceOwner : (workspaceReplaced ? null : workspaceOwner),
                  haveByIdWorkspace ? validationWorkspacePath : workspace,
                  liveFileId,
                  expectedWorkspaceFileId,
                  fallbackHash,
                  resolvedWorkspaceHandle,
                  activePeerNtfsFileId);
                if (fbState != null) {
                  fbState.Holders = PruneLiveHolders(fbState.Holders, profile);
                  loaded.Add(new LoadedPathState {
                    Directory = dir,
                    FilePath = fallbackFile,
                    State = fbState,
                    IsPerUser = IsPerUserGrantsDirectory(dir, effectiveUserDir),
                  });
                }
              }
            }
          }
          if (loaded.Count == 0) {
            if (legacyRestoreLabel) {
              RestoreMandatoryLabel(!String.IsNullOrEmpty(resolvedLivePath) ? resolvedLivePath : workspace, legacyOriginalLabel, expectedWorkspaceFileId, resolvedWorkspaceHandle);
            }
            return;
          }

          // Unify remaining live holders across ALL candidate directories
          // (adminSharedDir + userDir) AND primary/confirmed-NTFS-peer/fallback
          // keys. ONLY restore OriginalLabelSddl when combined live holders reach
          // 0 AND live NTFS/ReFS File-ID === unified.FileId!
          var combinedHolders = new List<PathHolder>();
          bool combinedAppliedLow = false;
          bool combinedWasNull = false;
          string anchorFileId = !String.IsNullOrEmpty(expectedWorkspaceFileId)
            ? expectedWorkspaceFileId
            : (hasLiveFileId && !String.IsNullOrEmpty(liveFileId) ? liveFileId : "");
          string combinedFileId = PreferCanonicalFileId(anchorFileId, activePeerNtfsFileId);
          bool hasVerifiedFileIdState = false;
          SharedPathState labelCarrier = null;
          for (int i = 0; i < loaded.Count; ++i) {
            SharedPathState st = loaded[i].State;
            combinedHolders = MergeLiveHolders(combinedHolders, st.Holders, profile);
            if (st.WasNullDacl) combinedWasNull = true;
            // [DSH R13 #5 + Pi R11 #3 + OC R12 #14 + OC R13 #10] ONLY adopt
            // OriginalLabelSddl / AppliedLowLabel from records carrying their OWN
            // verified non-empty FileId matching anchorFileId / confirmed-NTFS
            // peer activePeerNtfsFileId (NEVER from an unverified File-ID-less
            // legacy record!).
            if (!String.IsNullOrEmpty(st.FileId) &&
                (String.IsNullOrEmpty(combinedFileId) ||
                 FileIdMatchesLiveOrLegacyNtfs(st.FileId, combinedFileId, activePeerNtfsFileId) ||
                 FileIdMatchesLiveOrLegacyNtfs(st.FileId, anchorFileId, activePeerNtfsFileId))) {
              hasVerifiedFileIdState = true;
              combinedFileId = PreferCanonicalFileId(combinedFileId, st.FileId);
              if (st.AppliedLowLabel) combinedAppliedLow = true;
              if (labelCarrier == null) {
                labelCarrier = st;
              } else {
                string bestLabel = SelectConsolidatedOriginalLabel(labelCarrier, st);
                labelCarrier = new SharedPathState {
                  CanonicalPath = exactWorkspacePath,
                  FileId = combinedFileId,
                  OriginalLabelSddl = bestLabel,
                  AppliedLowLabel = labelCarrier.AppliedLowLabel || st.AppliedLowLabel,
                  WasNullDacl = labelCarrier.WasNullDacl || st.WasNullDacl,
                };
              }
            }
          }
          if (haveByIdWorkspace && !String.IsNullOrEmpty(resolvedLivePath)) {
            workspace = PreserveExactFullPath(resolvedLivePath);
            exactWorkspacePath = workspace;
          } else if (!hasLiveFileId && !String.IsNullOrEmpty(combinedFileId)) {
            for (int i = 0; i < loaded.Count; ++i) {
              string candPath = loaded[i].State != null ? loaded[i].State.CanonicalPath : null;
              if (!String.IsNullOrEmpty(candPath)) {
                try {
                  if (VerifyLiveNtfsFileIdentity(candPath, combinedFileId)) {
                    workspace = PreserveExactFullPath(candPath);
                    exactWorkspacePath = workspace;
                    break;
                  }
                } catch (IOException) {
                } catch (UnauthorizedAccessException) {
                }
              }
            }
          }
          SharedPathState unified = new SharedPathState {
            CanonicalPath = exactWorkspacePath,
            FileId = combinedFileId,
            OriginalLabelSddl = labelCarrier != null && labelCarrier.OriginalLabelSddl != null ? labelCarrier.OriginalLabelSddl : null,
            AppliedLowLabel = combinedAppliedLow,
            WasNullDacl = combinedWasNull,
            Holders = combinedHolders,
          };

          if (combinedHolders.Count == 0) {
            // [Pi R11 #5 + Pi R12 #2 + Pi R13 #1/#2/#4 + OC R12 #15] Delegate directly
            // to RestoreSharedPathOriginals -> RestoreMandatoryLabel (passing the
            // already-pinned resolvedWorkspaceHandle when available), so an
            // unreadable replacement at oldPath (ERROR_ACCESS_DENIED = 5),
            // reparse point, missing path (2/3), or File-ID mismatch NEVER
            // blocks last-holder label recovery via OpenFileById while
            // BlockedReparse / UnexpectedTarget / VolumeUnavailable fail closed
            // BEFORE DeleteStateFileDirect!
            if (haveByIdWorkspace) {
              RestoreSharedPathOriginals(workspace, unified, resolvedWorkspaceHandle);
            } else {
              RestoreSharedPathOriginals(workspace, unified);
            }
            // [OC R11 #11 + OC R14 #9] NEVER gate File.Delete(stateFile) behind File.Exists:
            // clean up any trusted companion .sids.json sidecar and call
            // DeleteStateFileDirect directly so ERROR_ACCESS_DENIED / IO
            // errors propagate fail-closed instead of leaving a completed state
            // file intact on disk for replay!
            SecurityIdentifier releaseCleanupOwner = haveByIdWorkspace ? workspaceOwner : (workspaceReplaced ? null : workspaceOwner);
            string releaseCleanupPath = haveByIdWorkspace ? validationWorkspacePath : (workspaceReplaced ? null : validationWorkspacePath);
            for (int i = 0; i < loaded.Count; ++i) {
              CleanupStaleSharedStateSidHints(loaded[i].FilePath, releaseCleanupOwner, releaseCleanupPath, resolvedWorkspaceHandle);
              DeleteStateFileDirect(loaded[i].FilePath);
            }
          } else {
            // [OC R9 #17 + DSH R13 #5 + OC R12 #14 + OC R13 #10] Persist ONE SINGLE
            // canonical state file for surviving holders:
            // - On confirmed NTFS: state-<fid64>.json (legacyCompat) and retire any
            //   stray intermediate state-<fid128>.json!
            // - On confirmed ReFS: state-<fid128>.json (full v2 schema) ONLY!
            // If migrating a File-ID-less legacy record onto liveFileId, clear
            // OriginalLabelSddl / AppliedLowLabel!
            LoadedPathState primary = loaded[0];
            string primaryPath = primary.FilePath;
            string anchorLiveId = (!workspaceReplaced && hasLiveFileId) ? liveFileId : combinedFileId;
            string preferredFileId = PreferCanonicalFileId(anchorLiveId, activePeerNtfsFileId);
            string relLegacyNtfsFileId = PickLegacyNtfsFileId(anchorLiveId, activePeerNtfsFileId);
            string relExtFileId = PickExtendedFileId(anchorLiveId, activePeerNtfsFileId);
            if (!String.IsNullOrEmpty(preferredFileId) && (!workspaceReplaced || haveByIdWorkspace)) {
              if (!hasVerifiedFileIdState || String.IsNullOrEmpty(unified.FileId)) {
                unified.OriginalLabelSddl = null;
                unified.AppliedLowLabel = false;
              }
              unified.FileId = preferredFileId;
              primaryPath = SharedStateFile(primary.Directory, ComputeStateHashFromFileId(preferredFileId));
            }
            var extraWriters = new List<SecurityIdentifier>();
            var retireCandidates = new List<string>();
            for (int i = 0; i < loaded.Count; ++i) {
              retireCandidates.Add(loaded[i].FilePath);
              if (!primary.IsPerUser && (!workspaceReplaced || haveByIdWorkspace) && !loaded[i].IsPerUser) {
                CollectAuthorizedWritersFromFile(loaded[i].FilePath, workspaceOwner, workspace, extraWriters, resolvedWorkspaceHandle);
              }
            }
            SaveRollingNtfsStateAndRetireSuperseded(
              primary.Directory, unified, relExtFileId, relLegacyNtfsFileId, primaryPath,
              workspaceOwner, primary.IsPerUser, extraWriters, resolvedWorkspaceHandle, retireCandidates);
          }
        } finally {
          if (resolvedWorkspaceHandle != null) resolvedWorkspaceHandle.Dispose();
        }
      };
      var lockHashes = new List<string>();
      lockHashes.Add(pathHash);
      if (hasDistinctPeerNtfs) lockHashes.Add(peerNtfsHash);
      if (hasDistinctFallback) lockHashes.Add(fallbackHash);
      SerializedPathHashes(lockHashes, releaseBody);
    }

    static void SweepOrphanSharedStates(string directory, string peerDirectory) {
      if (String.IsNullOrEmpty(directory)) return;
      string[] files;
      try { files = Directory.GetFiles(directory, "state-*.json"); }
      catch (DirectoryNotFoundException) { return; }
      catch (UnauthorizedAccessException) { return; }
      // [OC R11 #2] Discover peer grant directories without Directory.Exists;
      // treat unreadable peer discovery (ERROR_ACCESS_DENIED / transient IO) as
      // peerDiscoveryUnreadable = true so sweep fails closed without falsely
      // concluding 0 live holders!
      bool peerDiscoveryUnreadable = false;
      string effectiveUserDir = null;
      try {
        effectiveUserDir = TryGetExistingUserGrantsDir();
      } catch (UnauthorizedAccessException) {
        peerDiscoveryUnreadable = true;
      } catch (IOException) {
        peerDiscoveryUnreadable = true;
      }
      string discoveredAdminDir = null;
      try {
        discoveredAdminDir = TryGetVerifiedAdminSharedGrantsDir();
      } catch (UnauthorizedAccessException) {
        peerDiscoveryUnreadable = true;
      } catch (IOException) {
        peerDiscoveryUnreadable = true;
      }
      foreach (var file in files) {
        string statePath = file;
        string name = Path.GetFileNameWithoutExtension(statePath);
        if (!name.StartsWith("state-")) continue;
        if (name.EndsWith(".sids", StringComparison.Ordinal)) {
          string hintsHash = name.Substring("state-".Length, name.Length - "state-".Length - ".sids".Length);
          if (hintsHash.Length == 64) {
            TrySweepOrphanSidHintsFile(directory, statePath, hintsHash);
          }
          continue;
        }
        string pathHash = name.Substring("state-".Length);
        if (pathHash.Length != 64) continue;

        var companionHashes = new List<string>();
        var seenCompanions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        seenCompanions.Add(pathHash);
        bool shouldSweep = false;
        Serialized("Path-" + pathHash, delegate {
          SharedPathState peek;
          try { peek = LoadSharedState(statePath, null); }
          catch (UnauthorizedAccessException) { return; }
          catch (IOException) { return; }
          if (!String.IsNullOrEmpty(peek.FileId)) {
            // [Pi R12 #4 + Pi R12 #2 + OC R12 #14 + OC R12 #15] Resolve peek.FileId
            // via OpenFileById (TryResolvePinnedWorkspaceHandle) first; once resolved
            // to the live non-reparse original directory, discover BOTH the confirmed-
            // NTFS rolling-upgrade peer File-ID hash (FID: <-> FID128:; NULL on ReFS!)
            // AND the fallback pathname hash, skipping re-querying peek.CanonicalPath!
            try {
              SafeFileHandle peekHandle;
              ByIdOpenStatus peekStatus;
              if (TryResolvePinnedWorkspaceHandle(
                  peek.CanonicalPath, peek.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                  out peekHandle, out peekStatus)) {
                using (peekHandle) {
                  string peekLivePath = TryGetFinalPathName(peekHandle);
                  string livePrimaryHash = ComputeStateHashFromFileId(peek.FileId);
                  string peekPeerFileId;
                  string livePeerNtfsHash = TryGetHandleNtfsUpgradePeerFileId(peekHandle, peek.FileId, true, out peekPeerFileId)
                    ? ComputeStateHashFromFileId(peekPeerFileId) : null;
                  string liveFallbackHash = !String.IsNullOrEmpty(peekLivePath)
                    ? ComputeFallbackPathHash(peekLivePath)
                    : (!String.IsNullOrEmpty(peek.CanonicalPath) ? ComputeFallbackPathHash(peek.CanonicalPath) : null);
                  if (!String.IsNullOrEmpty(livePrimaryHash) && seenCompanions.Add(livePrimaryHash)) {
                    companionHashes.Add(livePrimaryHash);
                  }
                  if (!String.IsNullOrEmpty(livePeerNtfsHash) && seenCompanions.Add(livePeerNtfsHash)) {
                    companionHashes.Add(livePeerNtfsHash);
                  }
                  if (!String.IsNullOrEmpty(liveFallbackHash) && seenCompanions.Add(liveFallbackHash)) {
                    companionHashes.Add(liveFallbackHash);
                  }
                }
              } else if (peekStatus == ByIdOpenStatus.BlockedReparse ||
                         peekStatus == ByIdOpenStatus.UnexpectedTarget ||
                         peekStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                return;
              }
            } catch (UnauthorizedAccessException) {
              return;
            } catch (IOException) {
              return;
            }
          } else if (!String.IsNullOrEmpty(peek.CanonicalPath)) {
            try {
              string liveFid;
              string liveLegacyNtfsFid;
              bool hasLiveFid = TryGetNtfsFileIdentities(peek.CanonicalPath, null, true, out liveFid, out liveLegacyNtfsFid);
              if (hasLiveFid && !String.IsNullOrEmpty(liveFid)) {
                string livePrimaryHash = ComputeStateHashFromFileId(liveFid);
                string livePeerNtfsHash = !String.IsNullOrEmpty(liveLegacyNtfsFid) ? ComputeStateHashFromFileId(liveLegacyNtfsFid) : null;
                string liveFallbackHash = ComputeFallbackPathHash(peek.CanonicalPath);
                if (!String.IsNullOrEmpty(livePrimaryHash) && seenCompanions.Add(livePrimaryHash)) {
                  companionHashes.Add(livePrimaryHash);
                }
                if (!String.IsNullOrEmpty(livePeerNtfsHash) && seenCompanions.Add(livePeerNtfsHash)) {
                  companionHashes.Add(livePeerNtfsHash);
                }
                if (!String.IsNullOrEmpty(liveFallbackHash) && seenCompanions.Add(liveFallbackHash)) {
                  companionHashes.Add(liveFallbackHash);
                }
              }
            } catch (UnauthorizedAccessException) {
              return;
            } catch (IOException) {
              return;
            }
          }
          shouldSweep = true;
        });
        if (!shouldSweep) continue;

        Action sweepBody = delegate {
          SharedPathState state;
          try { state = LoadSharedState(statePath, null); }
          catch (UnauthorizedAccessException) { return; }
          catch (IOException) { return; }

          SafeFileHandle sweepWorkspaceHandle = null;
          ByIdOpenStatus sweepByIdStatus = ByIdOpenStatus.VolumeUnavailable;
          string resolvedSweepPath = null;
          string sweepPeerNtfsFileId = null;
          try {
            if (!String.IsNullOrEmpty(state.FileId)) {
              try {
                if (TryResolvePinnedWorkspaceHandle(
                    state.CanonicalPath, state.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                    out sweepWorkspaceHandle, out sweepByIdStatus)) {
                  resolvedSweepPath = TryGetFinalPathName(sweepWorkspaceHandle);
                  TryGetHandleNtfsUpgradePeerFileId(sweepWorkspaceHandle, state.FileId, true, out sweepPeerNtfsFileId);
                } else if (sweepByIdStatus == ByIdOpenStatus.BlockedReparse ||
                           sweepByIdStatus == ByIdOpenStatus.UnexpectedTarget ||
                           sweepByIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                  return;
                }
              } catch (UnauthorizedAccessException) {
                return;
              } catch (IOException) {
                return;
              }
            }

            int before = state.Holders.Count;
            state.Holders = PruneLiveHolders(state.Holders, null);

            // [OC R11 #2 + OC R12 #14] Unify orphan detection across BOTH
            // adminSharedDir and userDir (plus peerDirectory) AND primary
            // File-ID hash, confirmed-NTFS rolling-upgrade peer hash (FID: <->
            // FID128:), and fallback pathname hash WITHOUT Directory.Exists
            // pre-filters so an unreadable peer directory ALWAYS sets
            // peerUnreadable = true and aborts sweep fail-closed!
            var peerDirs = new List<string>();
            var seenPeers = new HashSet<string>(StringComparer.Ordinal);
            seenPeers.Add(CanonicalTargetPath(directory));
            string[] peerCandidates = new string[] { discoveredAdminDir, peerDirectory, effectiveUserDir };
            for (int p = 0; p < peerCandidates.Length; ++p) {
              string cand = peerCandidates[p];
              if (String.IsNullOrEmpty(cand)) continue;
              if (seenPeers.Add(CanonicalTargetPath(cand))) peerDirs.Add(cand);
            }

            var peerEntries = new List<LoadedPathState>();
            var seenEntryPaths = new HashSet<string>(StringComparer.Ordinal);
            seenEntryPaths.Add(CanonicalTargetPath(statePath));
            bool peerUnreadable = peerDiscoveryUnreadable;
            for (int p = 0; p < peerDirs.Count; ++p) {
              string pDir = peerDirs[p];
              string pFile = SharedStateFile(pDir, pathHash);
              if (!seenEntryPaths.Add(CanonicalTargetPath(pFile))) continue;
              SharedPathState pState;
              try { pState = LoadSharedState(pFile, null); }
              catch (FileNotFoundException) { continue; }
              catch (DirectoryNotFoundException) { continue; }
              catch (UntrustedStateFileException) { continue; }
              catch (UnauthorizedAccessException) { peerUnreadable = true; continue; }
              catch (IOException) { peerUnreadable = true; continue; }
              pState.Holders = PruneLiveHolders(pState.Holders, null);
              peerEntries.Add(new LoadedPathState {
                Directory = pDir,
                FilePath = pFile,
                State = pState,
                IsPerUser = IsPerUserGrantsDirectory(pDir, effectiveUserDir),
              });
            }
            if (companionHashes.Count > 0) {
              var companionDirs = new List<string>();
              companionDirs.Add(directory);
              for (int p = 0; p < peerDirs.Count; ++p) companionDirs.Add(peerDirs[p]);
              string companionAnchorPath = !String.IsNullOrEmpty(resolvedSweepPath)
                ? resolvedSweepPath
                : (String.IsNullOrEmpty(state.FileId) ? state.CanonicalPath : null);
              for (int ch = 0; ch < companionHashes.Count; ++ch) {
                string companionHash = companionHashes[ch];
                for (int c = 0; c < companionDirs.Count; ++c) {
                  string cDir = companionDirs[c];
                  string cFile = SharedStateFile(cDir, companionHash);
                  if (!seenEntryPaths.Add(CanonicalTargetPath(cFile))) continue;
                  SharedPathState cState;
                  try { cState = LoadSharedState(cFile, null); }
                  catch (FileNotFoundException) { continue; }
                  catch (DirectoryNotFoundException) { continue; }
                  catch (UntrustedStateFileException) { continue; }
                  catch (UnauthorizedAccessException) {
                    peerUnreadable = true;
                    continue;
                  }
                  catch (IOException) {
                    peerUnreadable = true;
                    continue;
                  }
                  bool companionMatched;
                  try {
                    companionMatched = MatchesCompanionState(cState, state, companionAnchorPath, companionHash, sweepPeerNtfsFileId);
                  } catch (UnauthorizedAccessException) {
                    peerUnreadable = true;
                    continue;
                  } catch (IOException) {
                    peerUnreadable = true;
                    continue;
                  }
                  if (!companionMatched) {
                    continue;
                  }
                  cState.Holders = PruneLiveHolders(cState.Holders, null);
                  peerEntries.Add(new LoadedPathState {
                    Directory = cDir,
                    FilePath = cFile,
                    State = cState,
                    IsPerUser = IsPerUserGrantsDirectory(cDir, effectiveUserDir),
                  });
                }
              }
            }
            if (peerUnreadable) {
              return;
            }

            List<PathHolder> combinedHolders = MergeLiveHolders(state.Holders, null, null);
            bool stateHasFileId = !String.IsNullOrEmpty(state.FileId);
            bool combinedAppliedLow = stateHasFileId && state.AppliedLowLabel;
            bool combinedWasNull = state.WasNullDacl;
            string combinedFileId = stateHasFileId ? PreferCanonicalFileId(state.FileId, sweepPeerNtfsFileId) : "";
            bool hasVerifiedFileIdState = stateHasFileId;
            SharedPathState labelCarrier = stateHasFileId ? state : null;
            string fallbackCanonical = state.CanonicalPath;
            for (int p = 0; p < peerEntries.Count; ++p) {
              SharedPathState pState = peerEntries[p].State;
              combinedHolders = MergeLiveHolders(combinedHolders, pState.Holders, null);
              if (pState.WasNullDacl) combinedWasNull = true;
              if (String.IsNullOrEmpty(fallbackCanonical) && !String.IsNullOrEmpty(pState.CanonicalPath)) {
                fallbackCanonical = pState.CanonicalPath;
              }
              // [DSH R13 #5 + Pi R11 #3 + OC R12 #14 + OC R13 #10] ONLY adopt
              // OriginalLabelSddl / AppliedLowLabel from records carrying their OWN
              // verified non-empty FileId matching combinedFileId or confirmed-NTFS
              // peer sweepPeerNtfsFileId.
              if (!String.IsNullOrEmpty(pState.FileId) &&
                  (String.IsNullOrEmpty(combinedFileId) ||
                   FileIdMatchesLiveOrLegacyNtfs(pState.FileId, combinedFileId, sweepPeerNtfsFileId) ||
                   FileIdMatchesLiveOrLegacyNtfs(pState.FileId, state.FileId, sweepPeerNtfsFileId))) {
                hasVerifiedFileIdState = true;
                combinedFileId = PreferCanonicalFileId(combinedFileId, pState.FileId);
                if (pState.AppliedLowLabel) combinedAppliedLow = true;
                if (labelCarrier == null) {
                  labelCarrier = pState;
                } else {
                  string bestLabel = SelectConsolidatedOriginalLabel(labelCarrier, pState);
                  labelCarrier = new SharedPathState {
                    CanonicalPath = !String.IsNullOrEmpty(state.CanonicalPath) ? state.CanonicalPath : pState.CanonicalPath,
                    FileId = combinedFileId,
                    OriginalLabelSddl = bestLabel,
                    AppliedLowLabel = labelCarrier.AppliedLowLabel || pState.AppliedLowLabel,
                    WasNullDacl = labelCarrier.WasNullDacl || pState.WasNullDacl,
                  };
                }
              }
            }

            string targetCanonical = !String.IsNullOrEmpty(fallbackCanonical)
              ? fallbackCanonical
              : (labelCarrier != null ? labelCarrier.CanonicalPath : "");
            SharedPathState unified = new SharedPathState {
              CanonicalPath = !String.IsNullOrEmpty(resolvedSweepPath) ? resolvedSweepPath : targetCanonical,
              FileId = combinedFileId,
              OriginalLabelSddl = labelCarrier != null && labelCarrier.OriginalLabelSddl != null ? labelCarrier.OriginalLabelSddl : null,
              AppliedLowLabel = combinedAppliedLow,
              WasNullDacl = combinedWasNull,
              Holders = combinedHolders,
            };
            string sweepPeerNtfsHash = !String.IsNullOrEmpty(sweepPeerNtfsFileId)
              ? ComputeStateHashFromFileId(sweepPeerNtfsFileId) : null;
            string stateFileIdHash = !String.IsNullOrEmpty(state.FileId)
              ? ComputeStateHashFromFileId(state.FileId) : null;

            if (combinedHolders.Count == 0) {
              if (!String.IsNullOrEmpty(unified.FileId)) {
                try {
                  string fallbackHashCheck = !String.IsNullOrEmpty(targetCanonical) ? ComputeFallbackPathHash(targetCanonical) : null;
                  string extraHashCheck = !String.IsNullOrEmpty(sweepPeerNtfsHash) ? sweepPeerNtfsHash : stateFileIdHash;
                  if (MatchesOrphanStateHash(pathHash, ComputeStateHashFromFileId(unified.FileId), fallbackHashCheck, unified.FileId, extraHashCheck) ||
                      (!String.IsNullOrEmpty(stateFileIdHash) && String.Equals(stateFileIdHash, pathHash, StringComparison.OrdinalIgnoreCase))) {
                    // [OC R11 #4 + Pi R12 #2 + Pi R12 #4 + OC R12 #15] Once OpenFileById
                    // resolves unified.FileId to the live non-reparse original
                    // directory, skip re-querying state.CanonicalPath (which may
                    // now be a junction throwing reparse IOException!), validate
                    // owner + authorized user B's ACE directly on activeHandle,
                    // restore label directly on the original directory, and fail
                    // closed WITHOUT deleting state files on BlockedReparse /
                    // UnexpectedTarget / VolumeUnavailable!
                    SafeFileHandle extraHandle = null;
                    try {
                      SafeFileHandle activeHandle = null;
                      ByIdOpenStatus activeStatus = ByIdOpenStatus.VolumeUnavailable;
                      if (FileIdMatchesLiveOrLegacyNtfs(unified.FileId, state.FileId, sweepPeerNtfsFileId)) {
                        activeHandle = sweepWorkspaceHandle;
                        activeStatus = sweepByIdStatus;
                      } else if (TryResolvePinnedWorkspaceHandle(
                          targetCanonical, unified.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES,
                          out extraHandle, out activeStatus)) {
                        activeHandle = extraHandle;
                      }
                      if (activeStatus == ByIdOpenStatus.BlockedReparse ||
                          activeStatus == ByIdOpenStatus.UnexpectedTarget ||
                          activeStatus == ByIdOpenStatus.VolumeUnavailable) {
                        return;
                      }
                      if (activeStatus == ByIdOpenStatus.Found && activeHandle != null && !activeHandle.IsInvalid) {
                        SecurityIdentifier resolvedOwner = GetHandleOwnerSid(activeHandle, targetCanonical);
                        string liveFinalPath = TryGetFinalPathName(activeHandle);
                        VerifyTrustedSharedStateFile(statePath, resolvedOwner, liveFinalPath, activeHandle);
                        for (int p = 0; p < peerEntries.Count; ++p) {
                          VerifyTrustedSharedStateFile(peerEntries[p].FilePath, resolvedOwner, liveFinalPath, activeHandle);
                        }
                        if (unified.AppliedLowLabel) {
                          RestoreMandatoryLabel(
                            !String.IsNullOrEmpty(liveFinalPath) ? liveFinalPath : targetCanonical,
                            unified.OriginalLabelSddl,
                            unified.FileId,
                            activeHandle);
                        }
                      } else if (activeStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                        return;
                      }
                    } finally {
                      if (extraHandle != null) extraHandle.Dispose();
                    }
                  }
                } catch (UnauthorizedAccessException) {
                  // Another account's private workspace or transient access error cannot
                  // be restored right now; leave the state file intact for retry.
                  return;
                } catch (IOException) {
                  return;
                }
              } else if (!String.IsNullOrEmpty(targetCanonical)) {
                try {
                  if (MatchesTargetStateHash(targetCanonical, unified.FileId, pathHash)) {
                    bool liveIdentityMatches = VerifyLiveNtfsFileIdentity(targetCanonical, unified.FileId);
                    if (liveIdentityMatches) {
                      SecurityIdentifier targetOwner = GetOwnerSid(targetCanonical);
                      VerifyTrustedSharedStateFile(statePath, targetOwner, targetCanonical);
                      for (int p = 0; p < peerEntries.Count; ++p) {
                        VerifyTrustedSharedStateFile(peerEntries[p].FilePath, targetOwner, targetCanonical);
                      }
                      RestoreSharedPathOriginals(targetCanonical, unified);
                    }
                  }
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  return;
                }
              }
              try { DeleteSharedStateSidHintsDirect(statePath); } catch (UnauthorizedAccessException) {} catch (IOException) {}
              try { DeleteStateFileDirect(statePath); } catch (UnauthorizedAccessException) {} catch (IOException) {}
              for (int p = 0; p < peerEntries.Count; ++p) {
                try { DeleteSharedStateSidHintsDirect(peerEntries[p].FilePath); }
                catch (UnauthorizedAccessException) {} catch (IOException) {}
                try { DeleteStateFileDirect(peerEntries[p].FilePath); }
                catch (UnauthorizedAccessException) {} catch (IOException) {}
              }
            } else if (peerEntries.Count > 0) {
              bool currentIsAdmin = !String.IsNullOrEmpty(discoveredAdminDir) && SameDirectoryPath(directory, discoveredAdminDir);
              LoadedPathState adminPeer = null;
              for (int p = 0; p < peerEntries.Count; ++p) {
                if (!String.IsNullOrEmpty(discoveredAdminDir) && SameDirectoryPath(peerEntries[p].Directory, discoveredAdminDir)) {
                  adminPeer = peerEntries[p];
                  break;
                }
              }
              try {
                string authoritativeHash = pathHash;
                string sweepExtFileId = null;
                string sweepLegacyFileId = null;
                SafeFileHandle activeHandle = (sweepWorkspaceHandle != null && !sweepWorkspaceHandle.IsInvalid &&
                  !String.IsNullOrEmpty(unified.FileId) &&
                  FileIdMatchesLiveOrLegacyNtfs(unified.FileId, state.FileId, sweepPeerNtfsFileId))
                  ? sweepWorkspaceHandle : null;
                if (activeHandle != null) {
                  sweepExtFileId = PickExtendedFileId(unified.FileId, sweepPeerNtfsFileId);
                  if (String.IsNullOrEmpty(sweepExtFileId)) sweepExtFileId = PickExtendedFileId(state.FileId, sweepPeerNtfsFileId);
                  sweepLegacyFileId = PickLegacyNtfsFileId(unified.FileId, sweepPeerNtfsFileId);
                  if (String.IsNullOrEmpty(sweepLegacyFileId)) sweepLegacyFileId = PickLegacyNtfsFileId(state.FileId, sweepPeerNtfsFileId);
                  string preferredId = PreferCanonicalFileId(sweepLegacyFileId, sweepExtFileId);
                  if (!String.IsNullOrEmpty(preferredId)) {
                    unified.FileId = preferredId;
                    authoritativeHash = ComputeStateHashFromFileId(preferredId);
                  }
                } else if (!String.IsNullOrEmpty(targetCanonical)) {
                  string liveTargetFileId;
                  string liveTargetPeerFileId;
                  if (TryGetNtfsFileIdentities(targetCanonical, null, true, out liveTargetFileId, out liveTargetPeerFileId) &&
                      (String.IsNullOrEmpty(unified.FileId) ||
                       FileIdMatchesLiveOrLegacyNtfs(unified.FileId, liveTargetFileId, liveTargetPeerFileId))) {
                    if (!hasVerifiedFileIdState || String.IsNullOrEmpty(unified.FileId)) {
                      // [DSH R13 #5] Clear unverified pre-File-ID label before binding liveTargetFileId.
                      unified.OriginalLabelSddl = null;
                      unified.AppliedLowLabel = false;
                    }
                    sweepExtFileId = PickExtendedFileId(liveTargetFileId, liveTargetPeerFileId);
                    sweepLegacyFileId = PickLegacyNtfsFileId(liveTargetFileId, liveTargetPeerFileId);
                    string preferredId = PreferCanonicalFileId(liveTargetFileId, liveTargetPeerFileId);
                    authoritativeHash = ComputeStateHashFromFileId(preferredId);
                    unified.FileId = preferredId;
                  }
                }
                SecurityIdentifier targetOwner = activeHandle != null
                  ? GetHandleOwnerSid(activeHandle, targetCanonical)
                  : TryGetOwnerSidOrNullIfAbsent(targetCanonical);
                string authDir = currentIsAdmin ? directory : (adminPeer != null ? adminPeer.Directory : directory);
                bool authIsPerUser = IsPerUserGrantsDirectory(authDir, effectiveUserDir);
                string authFile = SharedStateFile(authDir, authoritativeHash);
                var preservedWriters = new List<SecurityIdentifier>();
                var retireCandidates = new List<string>();
                retireCandidates.Add(statePath);
                if (!authIsPerUser && (activeHandle != null || !String.IsNullOrEmpty(targetCanonical))) {
                  if (!IsPerUserGrantsDirectory(directory, effectiveUserDir)) {
                    CollectAuthorizedWritersFromFile(statePath, targetOwner, unified.CanonicalPath, preservedWriters, activeHandle);
                  }
                }
                for (int p = 0; p < peerEntries.Count; ++p) {
                  retireCandidates.Add(peerEntries[p].FilePath);
                  if (!authIsPerUser && !peerEntries[p].IsPerUser && (activeHandle != null || !String.IsNullOrEmpty(targetCanonical))) {
                    CollectAuthorizedWritersFromFile(peerEntries[p].FilePath, targetOwner, unified.CanonicalPath, preservedWriters, activeHandle);
                  }
                }
                SaveRollingNtfsStateAndRetireSuperseded(
                  authDir, unified, sweepExtFileId, sweepLegacyFileId, authFile,
                  targetOwner, authIsPerUser, preservedWriters, activeHandle, retireCandidates);
              } catch (UnauthorizedAccessException) {} catch (IOException) {}
            } else if (state.Holders.Count != before) {
              try {
                string authoritativeHash = pathHash;
                string sweepExtFileId = null;
                string sweepLegacyFileId = null;
                SafeFileHandle activeHandle = (sweepWorkspaceHandle != null && !sweepWorkspaceHandle.IsInvalid)
                  ? sweepWorkspaceHandle : null;
                if (activeHandle != null && !String.IsNullOrEmpty(state.FileId)) {
                  string preferredId = PreferCanonicalFileId(state.FileId, sweepPeerNtfsFileId);
                  sweepExtFileId = PickExtendedFileId(state.FileId, sweepPeerNtfsFileId);
                  sweepLegacyFileId = PickLegacyNtfsFileId(state.FileId, sweepPeerNtfsFileId);
                  state.FileId = preferredId;
                  authoritativeHash = ComputeStateHashFromFileId(preferredId);
                  if (!String.IsNullOrEmpty(resolvedSweepPath)) {
                    state.CanonicalPath = resolvedSweepPath;
                  }
                } else if (!String.IsNullOrEmpty(targetCanonical)) {
                  string liveTargetFileId;
                  string liveTargetPeerFileId;
                  if (TryGetNtfsFileIdentities(targetCanonical, null, true, out liveTargetFileId, out liveTargetPeerFileId) &&
                      (String.IsNullOrEmpty(state.FileId) ||
                       FileIdMatchesLiveOrLegacyNtfs(state.FileId, liveTargetFileId, liveTargetPeerFileId))) {
                    if (String.IsNullOrEmpty(state.FileId)) {
                      // [DSH R13 #5] Clear unverified pre-File-ID label before binding liveTargetFileId.
                      state.OriginalLabelSddl = null;
                      state.AppliedLowLabel = false;
                    }
                    sweepExtFileId = PickExtendedFileId(liveTargetFileId, liveTargetPeerFileId);
                    sweepLegacyFileId = PickLegacyNtfsFileId(liveTargetFileId, liveTargetPeerFileId);
                    string preferredId = PreferCanonicalFileId(liveTargetFileId, liveTargetPeerFileId);
                    authoritativeHash = ComputeStateHashFromFileId(preferredId);
                    state.FileId = preferredId;
                  }
                }
                SecurityIdentifier targetOwner = activeHandle != null
                  ? GetHandleOwnerSid(activeHandle, state.CanonicalPath)
                  : TryGetOwnerSidOrNullIfAbsent(state.CanonicalPath);
                bool dirIsPerUser = IsPerUserGrantsDirectory(directory, effectiveUserDir);
                string authFile = SharedStateFile(directory, authoritativeHash);
                var preservedWriters = new List<SecurityIdentifier>();
                if (!dirIsPerUser && (activeHandle != null || !String.IsNullOrEmpty(state.CanonicalPath))) {
                  CollectAuthorizedWritersFromFile(statePath, targetOwner, state.CanonicalPath, preservedWriters, activeHandle);
                }
                var retireCandidates = new List<string>();
                retireCandidates.Add(statePath);
                SaveRollingNtfsStateAndRetireSuperseded(
                  directory, state, sweepExtFileId, sweepLegacyFileId, authFile,
                  targetOwner, dirIsPerUser, preservedWriters, activeHandle, retireCandidates);
              } catch (UnauthorizedAccessException) {} catch (IOException) {}
            }
          } finally {
            if (sweepWorkspaceHandle != null) sweepWorkspaceHandle.Dispose();
          }
        };

        var lockHashes = new List<string>();
        lockHashes.Add(pathHash);
        for (int ch = 0; ch < companionHashes.Count; ++ch) {
          lockHashes.Add(companionHashes[ch]);
        }
        SerializedPathHashes(lockHashes, sweepBody);
      }
    }

    // Use ONE canonical Global\ mutex namespace — NEVER silently fall back to
    // Local\ when Global\ creation/open is denied, which would split holder
    // counts across sessions/accounts sharing a workspace. Fail closed instead.
    static Mutex OpenOrCreateMutex(string name, bool machineWide) {
      MutexSecurity security = null;
      if (machineWide) {
        security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
          MutexRights.Synchronize | MutexRights.Modify,
          AccessControlType.Allow));
      }
      bool createdNew;
      for (int attempt = 0; attempt < 2; ++attempt) {
        try {
          return machineWide ? new Mutex(false, name, out createdNew, security) : new Mutex(false, name);
        } catch (UnauthorizedAccessException e) {
          try {
            return Mutex.OpenExisting(name, MutexRights.Synchronize | MutexRights.Modify);
          } catch (WaitHandleCannotBeOpenedException) {
            if (attempt == 0) continue;
            throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces", e);
          } catch (Exception openErr) {
            throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces: " + openErr.Message, openErr);
          }
        }
      }
      throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces");
    }

    // Serialize read/modify/write of DACLs and shared state, releasing the
    // mutex during the workload. Lock order is always user mutex -> path mutex.
    // Path mutexes ("Path-<sha256>") are machine-wide (NO UserSid) under ONE
    // canonical Global\ namespace so overlapping Windows accounts/sessions
    // sharing a workspace always synchronize on ONE holder-count record.
    static void Serialized(string mutexSuffix, Action operation) {
      bool isPathMutex = !String.IsNullOrEmpty(mutexSuffix) && mutexSuffix.StartsWith("Path-", StringComparison.Ordinal);
      string name = isPathMutex
        ? @"Global\UnitFlow-Grants-" + mutexSuffix
        : @"Global\UnitFlow-Grants-" + WindowsIdentity.GetCurrent().User.Value +
          (String.IsNullOrEmpty(mutexSuffix) ? "" : "-" + mutexSuffix);
      using (var mutex = OpenOrCreateMutex(name, isPathMutex)) {
        try { if (!mutex.WaitOne(15000)) throw new IOException("Sandbox grant mutex busy"); }
        catch (AbandonedMutexException) {}
        try { operation(); } finally { mutex.ReleaseMutex(); }
      }
    }

    // Acquire 1..N per-path Global\ mutexes in strict canonical lexicographical
    // order (StringComparer.OrdinalIgnoreCase) so dual/triple-key locks across
    // 128-bit FID128:, confirmed-NTFS legacy 64-bit FID:, and legacy pathname
    // hashes are 100% deadlock-free!
    static void SerializedPathHashes(List<string> rawHashes, Action operation) {
      var unique = new List<string>();
      var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      if (rawHashes != null) {
        for (int i = 0; i < rawHashes.Count; ++i) {
          string h = rawHashes[i];
          if (!String.IsNullOrEmpty(h) && seen.Add(h)) {
            unique.Add(h);
          }
        }
      }
      unique.Sort(StringComparer.OrdinalIgnoreCase);
      SerializedPathHashesAt(unique, 0, operation);
    }

    static void SerializedPathHashesAt(List<string> sortedHashes, int index, Action operation) {
      if (sortedHashes == null || index >= sortedHashes.Count) {
        operation();
        return;
      }
      Serialized("Path-" + sortedHashes[index], delegate {
        SerializedPathHashesAt(sortedHashes, index + 1, operation);
      });
    }
    static bool ResolveSecondaryTargetNullDaclFlag(
        string directory,
        string userDirectory,
        string path,
        string targetFileId,
        bool hasPerEntryNullDaclFlags,
        bool perEntryFlag,
        HashSet<string> legacyNullDaclExactPaths) {
      if (hasPerEntryNullDaclFlags) {
        if (perEntryFlag) return true;
        if (!String.IsNullOrEmpty(targetFileId)) {
          return IsSharedStateNullDacl(directory, userDirectory, path, targetFileId, true);
        }
        return false;
      }
      if (!String.IsNullOrEmpty(targetFileId) &&
          IsSharedStateNullDacl(directory, userDirectory, path, targetFileId, true)) {
        return true;
      }
      return legacyNullDaclExactPaths != null && !String.IsNullOrEmpty(path) &&
        legacyNullDaclExactPaths.Contains(PreserveExactFullPath(path));
    }

    static bool ResolveWorkspaceNullDaclFlag(
        string directory,
        string userDirectory,
        string workspace,
        string workspaceFileId,
        bool hasPerEntryNullDaclFlags,
        bool workspaceWasNullDaclFlag,
        HashSet<string> legacyNullDaclExactPaths) {
      if (hasPerEntryNullDaclFlags) {
        if (workspaceWasNullDaclFlag) return true;
        return IsSharedStateNullDacl(directory, userDirectory, workspace, workspaceFileId, !String.IsNullOrEmpty(workspaceFileId));
      }
      if (legacyNullDaclExactPaths != null && !String.IsNullOrEmpty(workspace) &&
          legacyNullDaclExactPaths.Contains(PreserveExactFullPath(workspace))) {
        return true;
      }
      return IsSharedStateNullDacl(directory, userDirectory, workspace, workspaceFileId, false);
    }

    static bool TryReadStrictJournalBool(BinaryReader reader, out bool value) {
      value = false;
      byte b = reader.ReadByte();
      if (b > 1) return false;
      value = b != 0;
      return true;
    }

    // [Scheme B / J2 + P1-2 & P1-3] Pure read-only schema classifier run
    // BEFORE Undo() on shared legacy root %LOCALAPPDATA%\UnitFlow\grants\<SID>\.
    // Requires affirmative OpenCode ownership: the unambiguous OpenCode v6
    // per-entry NULL-DACL trailer (workspaceWasNullDacl + deniedNullCount ==
    // deniedPaths.Length + bool[] + readNullCount == extraReadPaths.Count +
    // bool[] + optional workspaceLabelReleased at exact EOF). Rejects Pi
    // journals, DSH journals (both v5 and nullDaclFileIds v6), and ambiguous
    // shared-prefix pre-v6 records cleanly without mutating or deleting them.
    // Once this classifier returns true, Undo() runs without any schema catch
    // so every recovery or .protect ledger failure propagates fail-closed!
    static bool IsAffirmativelyOwnedLegacyOpenCodeJournal(FileStream journal) {
      if (journal == null || !journal.CanSeek) return false;
      try {
        journal.Position = 0;
        using (var reader = new BinaryReader(journal, Encoding.UTF8, true)) {
          string id = reader.ReadString();
          if (String.IsNullOrEmpty(id)) return false;
          string sidStr = reader.ReadString();
          if (String.IsNullOrEmpty(sidStr)) return false;
          SecurityIdentifier parsedSid = new SecurityIdentifier(sidStr);
          if (parsedSid == null) return false;
          bool appVal;
          if (!TryReadStrictJournalBool(reader, out appVal)) return false;
          string workspace = reader.ReadString();
          if (String.IsNullOrEmpty(workspace)) return false;
          bool roVal;
          if (!TryReadStrictJournalBool(reader, out roVal)) return false;
          int count = reader.ReadInt32();
          if (count < 0 || count > MaxJournalPathListCount) return false;
          for (int i = 0; i < count; ++i) reader.ReadString();
          int extraReadCount = 0;
          bool sawSentinel = false;
          while (journal.Position < journal.Length) {
            string entry = reader.ReadString();
            if (entry.Length == 0) {
              sawSentinel = true;
              break;
            }
            ++extraReadCount;
            if (extraReadCount > MaxJournalPathListCount) return false;
          }
          if (!sawSentinel) return false;
          bool restoreLabelVal;
          if (!TryReadStrictJournalBool(reader, out restoreLabelVal)) return false;
          reader.ReadString(); // originalLabel
          if (journal.Position >= journal.Length) return false;
          bool skipWsVal;
          if (!TryReadStrictJournalBool(reader, out skipWsVal)) return false;
          int nullCount = reader.ReadInt32();
          if (nullCount < 0 || nullCount > MaxJournalNullDaclCount) return false;
          for (int i = 0; i < nullCount; ++i) reader.ReadString();
          if (journal.Position >= journal.Length) return false;
          reader.ReadString(); // workspaceFileId
          if (journal.Position >= journal.Length) return false;
          int deniedFidCount = reader.ReadInt32();
          if (deniedFidCount < 0 || deniedFidCount > MaxJournalPathListCount || deniedFidCount != count) return false;
          for (int i = 0; i < deniedFidCount; ++i) reader.ReadString();
          if (journal.Position >= journal.Length) return false;
          int readFidCount = reader.ReadInt32();
          if (readFidCount < 0 || readFidCount > MaxJournalPathListCount || readFidCount != extraReadCount) return false;
          for (int i = 0; i < readFidCount; ++i) reader.ReadString();
          // Affirmative OpenCode v6 per-entry NULL-DACL trailer REQUIRED!
          // Pre-v6 records ending right after readFileIds are shared-prefix
          // ambiguous with legacy DSH v5 and MUST return false here.
          if (journal.Position >= journal.Length) return false;
          bool wsNullVal;
          if (!TryReadStrictJournalBool(reader, out wsNullVal)) return false;
          int deniedNullCount = reader.ReadInt32();
          if (deniedNullCount < 0 || deniedNullCount > MaxJournalPathListCount || deniedNullCount != count) return false;
          for (int i = 0; i < deniedNullCount; ++i) {
            bool flagVal;
            if (!TryReadStrictJournalBool(reader, out flagVal)) return false;
          }
          int readNullCount = reader.ReadInt32();
          if (readNullCount < 0 || readNullCount > MaxJournalPathListCount || readNullCount != extraReadCount) return false;
          for (int i = 0; i < readNullCount; ++i) {
            bool flagVal;
            if (!TryReadStrictJournalBool(reader, out flagVal)) return false;
          }
          if (journal.Position < journal.Length) {
            bool wsRelVal;
            if (!TryReadStrictJournalBool(reader, out wsRelVal)) return false;
          }
          return journal.Position == journal.Length;
        }
      } catch (EndOfStreamException) {
        return false;
      } catch (FormatException) {
        return false;
      } catch (ArgumentException) {
        return false;
      } finally {
        if (journal.CanSeek) journal.Position = 0;
      }
    }

    static bool ReadStrictJournalBool(BinaryReader reader) {
      bool value;
      if (!TryReadStrictJournalBool(reader, out value)) {
        throw new IOException("Invalid sandbox recovery journal");
      }
      return value;
    }

    static void Undo(string directory, string userDirectory, FileStream journal) {
      journal.Position = 0;
      string id, workspace, originalLabel = "", workspaceFileId = "";
      SecurityIdentifier sid;
      bool app, readOnly, restoreLabel = false, skipWorkspaceAcl = false;
      bool hasPerEntryNullDaclFlags = false;
      bool workspaceWasNullDaclFlag = false;
      bool workspaceLabelReleased = false;
      string[] deniedPaths;
      string[] deniedFileIds = null;
      string[] extraReadFileIds = null;
      bool[] deniedWasNullDacl = null;
      bool[] extraReadWasNullDacl = null;
      var extraReadPaths = new List<string>();
      // [OC R12 #12] Never uppercase legacy NULL-DACL paths (which collides
      // distinct NTFS case-sensitive siblings Jobs vs jobs); preserve exact
      // full paths for legacy v4/v5 journals and use per-entry flags + File-ID
      // shared state for v6+ journals!
      var legacyNullDaclExactPaths = new HashSet<string>(StringComparer.Ordinal);
      using (var reader = new BinaryReader(journal, Encoding.UTF8, true)) {
        id = reader.ReadString();
        if (String.IsNullOrEmpty(id)) throw new IOException("Invalid sandbox recovery journal");
        sid = new SecurityIdentifier(reader.ReadString());
        app = ReadStrictJournalBool(reader);
        workspace = reader.ReadString();
        if (String.IsNullOrEmpty(workspace)) throw new IOException("Invalid sandbox recovery journal");
        readOnly = ReadStrictJournalBool(reader);
        int count = reader.ReadInt32();
        if (count < 0 || count > MaxJournalPathListCount) throw new IOException("Invalid sandbox recovery journal");
        deniedPaths = new string[count];
        for (int i=0; i<count; ++i) deniedPaths[i] = reader.ReadString();
        // Older journals end immediately after the denied paths or readPaths.
        // Newer journals append an empty-string sentinel followed by label,
        // NULL-DACL / skipped-workspace-ACL recovery data, optional recorded
        // workspace File-ID, optional per-path File-ID arrays for denied and
        // extra-read directories (Pi R13 #5), and optional per-entry NULL-DACL
        // flags + optional workspaceReleased byte (OC R12 #12/#13).
        while (journal.Position < journal.Length) {
          string entry = reader.ReadString();
          if (entry.Length == 0) {
            restoreLabel = ReadStrictJournalBool(reader);
            originalLabel = reader.ReadString();
            if (journal.Position < journal.Length) {
              skipWorkspaceAcl = ReadStrictJournalBool(reader);
              int nullCount = reader.ReadInt32();
              if (nullCount < 0 || nullCount > MaxJournalNullDaclCount) throw new IOException("Invalid sandbox recovery journal");
              for (int i = 0; i < nullCount; ++i) legacyNullDaclExactPaths.Add(PreserveExactFullPath(reader.ReadString()));
              if (journal.Position < journal.Length) {
                workspaceFileId = reader.ReadString();
              }
              if (journal.Position < journal.Length) {
                int deniedFidCount = reader.ReadInt32();
                if (deniedFidCount < 0 || deniedFidCount > MaxJournalPathListCount) throw new IOException("Invalid sandbox recovery journal");
                if (deniedFidCount != deniedPaths.Length) throw new IOException("Invalid sandbox recovery journal");
                deniedFileIds = new string[deniedFidCount];
                for (int i = 0; i < deniedFidCount; ++i) deniedFileIds[i] = reader.ReadString();
              }
              if (journal.Position < journal.Length) {
                int readFidCount = reader.ReadInt32();
                if (readFidCount < 0 || readFidCount > MaxJournalPathListCount) throw new IOException("Invalid sandbox recovery journal");
                if (readFidCount != extraReadPaths.Count) throw new IOException("Invalid sandbox recovery journal");
                extraReadFileIds = new string[readFidCount];
                for (int i = 0; i < readFidCount; ++i) extraReadFileIds[i] = reader.ReadString();
              }
              if (journal.Position < journal.Length) {
                hasPerEntryNullDaclFlags = true;
                workspaceWasNullDaclFlag = ReadStrictJournalBool(reader);
                int deniedNullCount = reader.ReadInt32();
                if (deniedNullCount < 0 || deniedNullCount > MaxJournalPathListCount) throw new IOException("Invalid sandbox recovery journal");
                if (deniedNullCount != deniedPaths.Length) throw new IOException("Invalid sandbox recovery journal");
                deniedWasNullDacl = new bool[deniedNullCount];
                for (int i = 0; i < deniedNullCount; ++i) deniedWasNullDacl[i] = ReadStrictJournalBool(reader);
                int readNullCount = reader.ReadInt32();
                if (readNullCount < 0 || readNullCount > MaxJournalPathListCount) throw new IOException("Invalid sandbox recovery journal");
                if (readNullCount != extraReadPaths.Count) throw new IOException("Invalid sandbox recovery journal");
                extraReadWasNullDacl = new bool[readNullCount];
                for (int i = 0; i < readNullCount; ++i) extraReadWasNullDacl[i] = ReadStrictJournalBool(reader);
                if (journal.Position < journal.Length) {
                  workspaceLabelReleased = ReadStrictJournalBool(reader);
                }
              }
              if (journal.Position != journal.Length) {
                throw new IOException("Invalid sandbox recovery journal");
              }
            }
            break;
          }
          extraReadPaths.Add(entry);
        }
      }
      // [OC R11 #9 + Pi R12 #3 + Pi R13 #1/#2/#5 + OC R12 #12/#13/#15 + OC R13 #12]
      // Perform ALL secondary (denied & extra-read) AND workspace ACE removals
      // FIRST — BEFORE calling ReleasePathState! Do NOT unconditionally call
      // ReleasePathState in a finally block if secondary or workspace ACE cleanup
      // threw, AND DO NOT wipe restoreLabel / originalLabel from the .acl journal
      // before ReleasePathState! RestoreMandatoryLabelOnHandle checks the live
      // workspace Mandatory Integrity Label on the pinned handle BEFORE calling
      // SetSecurityInfo (restoring ONLY when live label == Low), so:
      // - Interrupted no-shared-state fallback before release -> still Low -> restores ONCE!
      // - Interrupted after restore (state delete or journal delete failed) + admin
      //   change Medium -> High -> live label != Low -> skips SetSecurityInfo (ZERO
      //   double-restore!) and deletes stale shared state & journal cleanly!
      Exception failure = null;
      var secondaryNullStatesToRelease = new List<KeyValuePair<string, string>>();
      var failedSecondaryFileIds = new HashSet<string>(StringComparer.Ordinal);
      var queuedSecondaryFileIds = new HashSet<string>(StringComparer.Ordinal);
      if (!String.IsNullOrEmpty(workspaceFileId)) queuedSecondaryFileIds.Add(workspaceFileId);

      for (int i = 0; i < deniedPaths.Length; ++i) {
        string path = deniedPaths[i];
        string deniedFileId = (deniedFileIds != null && i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i]))
          ? deniedFileIds[i] : null;
        try {
          bool deniedEntryWasNull = ResolveSecondaryTargetNullDaclFlag(
            directory, userDirectory, path, deniedFileId,
            hasPerEntryNullDaclFlags,
            deniedWasNullDacl != null && i < deniedWasNullDacl.Length && deniedWasNullDacl[i],
            legacyNullDaclExactPaths);
          ChangeRule(path, sid, FileSystemRights.FullControl, AccessControlType.Deny, false, deniedEntryWasNull, deniedFileId);
          if (deniedEntryWasNull && !String.IsNullOrEmpty(deniedFileId) && queuedSecondaryFileIds.Add(deniedFileId)) {
            secondaryNullStatesToRelease.Add(new KeyValuePair<string, string>(path, deniedFileId));
          }
        } catch (Exception e) {
          if (!String.IsNullOrEmpty(deniedFileId)) failedSecondaryFileIds.Add(deniedFileId);
          if (failure == null) failure = e;
        }
      }
      for (int i = 0; i < extraReadPaths.Count; ++i) {
        string path = extraReadPaths[i];
        string readFileId = (extraReadFileIds != null && i < extraReadFileIds.Length && !String.IsNullOrEmpty(extraReadFileIds[i]))
          ? extraReadFileIds[i] : null;
        try {
          bool readEntryWasNull = ResolveSecondaryTargetNullDaclFlag(
            directory, userDirectory, path, readFileId,
            hasPerEntryNullDaclFlags,
            extraReadWasNullDacl != null && i < extraReadWasNullDacl.Length && extraReadWasNullDacl[i],
            legacyNullDaclExactPaths);
          ChangeRule(path, sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow, false, readEntryWasNull, readFileId);
          if (readEntryWasNull && !String.IsNullOrEmpty(readFileId) && queuedSecondaryFileIds.Add(readFileId)) {
            secondaryNullStatesToRelease.Add(new KeyValuePair<string, string>(path, readFileId));
          }
        } catch (Exception e) {
          if (!String.IsNullOrEmpty(readFileId)) failedSecondaryFileIds.Add(readFileId);
          if (failure == null) failure = e;
        }
      }
      for (int i = 0; i < secondaryNullStatesToRelease.Count; ++i) {
        string secPath = secondaryNullStatesToRelease[i].Key;
        string secFid = secondaryNullStatesToRelease[i].Value;
        if (failedSecondaryFileIds.Contains(secFid)) continue;
        try { ReleaseSecondaryNullDaclState(directory, userDirectory, secPath, id, secFid); }
        catch (Exception e) { if (failure == null) failure = e; }
      }
      if (!skipWorkspaceAcl) {
        try {
          bool workspaceWasNullDacl = ResolveWorkspaceNullDaclFlag(
            directory, userDirectory, workspace, workspaceFileId,
            hasPerEntryNullDaclFlags, workspaceWasNullDaclFlag, legacyNullDaclExactPaths);
          ChangeRule(workspace, sid, readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify, AccessControlType.Allow, false, workspaceWasNullDacl, workspaceFileId);
        } catch (Exception e) { if (failure == null) failure = e; }
      }
      if (failure != null) throw failure;
      string journalDir = !String.IsNullOrEmpty(journal.Name) ? Path.GetDirectoryName(journal.Name) : null;
      string protectLedgerDir = !String.IsNullOrEmpty(journalDir) ? journalDir : userDirectory;
      if (app) ReleasePrivateRootProtections(directory, protectLedgerDir, id);

      // [OC R13 #12] Keep restoreLabel & originalLabel intact in the .acl journal
      // until File.Delete(record) runs AFTER ReleasePathState succeeds!
      // RestoreMandatoryLabelOnHandle enforces a pinned-handle live-label
      // idempotency guard (calling SetSecurityInfo ONLY when live label == Low),
      // eliminating BOTH interrupted no-state recovery loss AND double-restoration
      // of post-release admin label changes (Medium -> High) across ALL crash points!
      bool legacyRestoreLabelForCall = !workspaceLabelReleased && restoreLabel;
      ReleasePathState(directory, userDirectory, workspace, id, legacyRestoreLabelForCall, originalLabel, workspaceFileId);
      if (app) {
        int hr = DeleteAppContainerProfile(id);
        if (hr != unchecked((int)0x80070002) && hr != unchecked((int)0x80070490)) Marshal.ThrowExceptionForHR(hr);
      }
    }
    static void SweepStaleJournals(string journalDir, string sharedDirectory, string userDirectory, bool legacySharedRoot = false) {
      if (String.IsNullOrEmpty(journalDir)) return;
      string[] journalFiles;
      try { journalFiles = Directory.GetFiles(journalDir, "*.acl"); }
      catch (DirectoryNotFoundException) { return; }
      foreach (var file in journalFiles) {
        FileStream stale;
        try { stale = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException e) { if ((e.HResult & 65535) == 32) continue; throw; }
        bool shouldDelete = false;
        using (stale) {
          if (legacySharedRoot && !IsAffirmativelyOwnedLegacyOpenCodeJournal(stale)) {
            continue;
          }
          Undo(sharedDirectory, userDirectory, stale);
          shouldDelete = true;
        }
        if (shouldDelete) {
          File.Delete(file);
        }
      }
      // NEVER sweep orphan *.protect files in the shared legacy root <SID>\
      // because Pi, DSH, and OpenCode share the UFPL2 ledger schema; sweep
      // orphan *.protect strictly inside owned journal directories (<SID>\opencode\
      // and .unitflow-windows-grants). Migrated legacy OpenCode v6 .acl journals
      // still release their own paired <SID>\<profile>.protect inside Undo().
      if (!legacySharedRoot) {
        SweepOrphanPrivateProtections(journalDir, sharedDirectory);
      }
    }

    sealed class PrivateProtectionState {
      public string FileId;
      public string CanonicalPath;
      public bool OriginallyProtected;
      public bool AppliedByLauncher;
      public List<byte[]> CopiedAces = new List<byte[]>();
      public List<string> Holders = new List<string>();
    }

    sealed class PrivateProtectionEntry {
      public string Path;
      public string FileId;
    }

    static uint ProtectGetAclAceCount(IntPtr acl) {
      if (acl == IntPtr.Zero) return 0;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return info.AceCount;
    }

    static string CanonicalProtectFileId(string fileId) {
      if (String.IsNullOrEmpty(fileId)) return "";
      string trimmed = fileId.Trim();
      if (trimmed.StartsWith("FID128:", StringComparison.OrdinalIgnoreCase)) {
        string[] parts = trimmed.Substring(7).Split(':');
        if (parts.Length == 2) {
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + parts[1].ToLowerInvariant();
        }
        if (parts.Length == 3) {
          ulong hi, lo;
          if (UInt64.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out hi) &&
              UInt64.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out lo)) {
            byte[] loBytes = BitConverter.GetBytes(lo);
            byte[] hiBytes = BitConverter.GetBytes(hi);
            var sb = new StringBuilder(7 + parts[0].Length + 1 + 32);
            sb.Append("FID128:").Append(parts[0].ToLowerInvariant()).Append(':');
            for (int i = 0; i < loBytes.Length; ++i) sb.Append(loBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            for (int i = 0; i < hiBytes.Length; ++i) sb.Append(hiBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
          }
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + (parts[1] + parts[2]).ToLowerInvariant();
        }
        return "FID128:" + trimmed.Substring(7).ToLowerInvariant();
      }
      if (trimmed.StartsWith("FID:", StringComparison.OrdinalIgnoreCase)) {
        return "FID:" + trimmed.Substring(4).ToLowerInvariant();
      }
      string[] decParts = trimmed.Split(':');
      if (decParts.Length == 3) {
        uint vol, hi, lo;
        if (UInt32.TryParse(decParts[0], NumberStyles.None, CultureInfo.InvariantCulture, out vol) &&
            UInt32.TryParse(decParts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi) &&
            UInt32.TryParse(decParts[2], NumberStyles.None, CultureInfo.InvariantCulture, out lo)) {
          return String.Format(CultureInfo.InvariantCulture, "FID:{0:x8}:{1:x8}:{2:x8}", vol, hi, lo);
        }
      }
      return trimmed.ToLowerInvariant();
    }

    static string CanonicalProtectStateHash(string fileId) {
      return Sha256Hex("UFPR1:" + CanonicalProtectFileId(fileId));
    }

    static bool ReadDescriptorProtectedFailClosed(IntPtr sd, string targetPath) {
      ushort ctrl;
      uint rev;
      if (!GetSecurityDescriptorControl(sd, out ctrl, out rev)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect security descriptor control on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return (ctrl & SE_DACL_PROTECTED) != 0;
    }

    static List<byte[]> SnapshotAllRawAcesFailClosed(IntPtr acl, string targetPath) {
      var list = new List<byte[]>();
      if (acl == IntPtr.Zero) return list;
      uint count = ProtectGetAclAceCount(acl);
      for (uint i = 0; i < count; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to read ACE during private protection on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        AceHeader hdr = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (hdr.AceSize < 4) throw new IOException("Malformed ACE header during private protection on " + targetPath);
        byte[] raw = new byte[hdr.AceSize];
        Marshal.Copy(acePtr, raw, 0, hdr.AceSize);
        list.Add(raw);
      }
      return list;
    }

    static bool RawAceListsEqualExact(List<byte[]> a, List<byte[]> b) {
      if (a.Count != b.Count) return false;
      for (int i = 0; i < a.Count; ++i) {
        if (!AceBytesEqual(a[i], b[i])) return false;
      }
      return true;
    }

    static bool IsStrictlyUnderRoot(string root, string candidate) {
      if (String.IsNullOrEmpty(root) || String.IsNullOrEmpty(candidate)) return false;
      if (!IsSameOrDescendant(root, candidate)) return false;
      return !String.Equals(CanonicalTargetPath(root), CanonicalTargetPath(candidate), StringComparison.Ordinal);
    }

    static bool IsBeneathAnyGrantedRoot(string candidate, string workspace, string[] readPaths) {
      if (IsStrictlyUnderRoot(workspace, candidate)) return true;
      if (readPaths != null) {
        for (int i = 0; i < readPaths.Length; ++i) {
          if (IsStrictlyUnderRoot(readPaths[i], candidate)) return true;
        }
      }
      return false;
    }

    static bool IsTopLevelPrivateBeneathGrantedRoot(string candidate, string[] effectiveDenied, string workspace, string[] readPaths) {
      if (!IsBeneathAnyGrantedRoot(candidate, workspace, readPaths)) return false;
      if (effectiveDenied != null) {
        for (int i = 0; i < effectiveDenied.Length; ++i) {
          string other = effectiveDenied[i];
          if (String.IsNullOrEmpty(other)) continue;
          if (IsStrictlyUnderRoot(other, candidate) && Directory.Exists(other)) {
            return false;
          }
        }
      }
      return true;
    }

    static IntPtr BuildAclFromRawAces(List<byte[]> aces) {
      uint total = 8u;
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          total = checked(total + (uint)aces[i].Length);
        }
      }
      total = (total + 3u) & ~3u;
      IntPtr acl = Marshal.AllocHGlobal(checked((int)total));
      if (!InitializeAcl(acl, total, ACL_REVISION)) {
        int e = Marshal.GetLastWin32Error();
        Marshal.FreeHGlobal(acl);
        throw new IOException("InitializeAcl failed: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          byte[] raw = aces[i];
          GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
          try {
            if (!AddAce(acl, ACL_REVISION, 0xFFFFFFFFu, pin.AddrOfPinnedObject(), (uint)raw.Length)) {
              int e = Marshal.GetLastWin32Error();
              Marshal.FreeHGlobal(acl);
              throw new IOException("AddAce failed: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
          } finally {
            pin.Free();
          }
        }
      }
      return acl;
    }

    static List<SecurityIdentifier> BuildForbiddenAppContainerSids(SecurityIdentifier principal) {
      var list = new List<SecurityIdentifier>();
      if (principal != null) list.Add(principal);
      list.Add(new SecurityIdentifier("S-1-15-2-1"));
      list.Add(new SecurityIdentifier("S-1-15-2-2"));
      list.Add(WorkspaceCapability("registryRead"));
      list.Add(WorkspaceCapability("lpacInstrumentation"));
      return list;
    }

    static bool RawAceMatchesAnySid(byte[] raw, List<SecurityIdentifier> sids) {
      if (raw == null || raw.Length < 16 || sids == null || sids.Count == 0) return false;
      GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
      try {
        IntPtr aceSid = IntPtr.Add(pin.AddrOfPinnedObject(), 8);
        if (!IsValidSid(aceSid)) return false;
        SecurityIdentifier found = new SecurityIdentifier(aceSid);
        for (int i = 0; i < sids.Count; ++i) {
          if (sids[i] != null && sids[i].Equals(found)) return true;
        }
        return false;
      } finally {
        pin.Free();
      }
    }

    static bool DaclAllowsAnyAppContainerSid(IntPtr dacl, List<SecurityIdentifier> forbidden, string targetPath) {
      if (dacl == IntPtr.Zero) return true;
      List<byte[]> aces = SnapshotAllRawAcesFailClosed(dacl, targetPath);
      for (int i = 0; i < aces.Count; ++i) {
        byte[] raw = aces[i];
        if ((raw[1] & INHERIT_ONLY_ACE) != 0) continue;
        if (raw[0] != ACCESS_ALLOWED_ACE_TYPE) continue;
        if (RawAceMatchesAnySid(raw, forbidden)) return true;
      }
      return false;
    }

    static void AssertNotReparseIfPresent(string targetPath, string label) {
      try {
        FileAttributes attrs = File.GetAttributes(targetPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in " + label + ": " + targetPath);
        }
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void DeleteProtectFileStrict(string path) {
      try {
        File.Delete(path);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void WriteAtomicProtectBinary(string targetPath, Action<BinaryWriter> writeBody) {
      AssertNotReparseIfPresent(targetPath, "private protection state file");
      string dir = Path.GetDirectoryName(targetPath);
      if (!String.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
      string pending = targetPath + ".pending." + Guid.NewGuid().ToString("N");
      bool moved = false;
      try {
        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
          writeBody(writer);
          writer.Flush();
          stream.Flush(true);
        }
        if (!MoveFileExW(pending, targetPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to publish private protection state file: " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        moved = true;
      } finally {
        if (!moved) {
          try { DeleteProtectFileStrict(pending); } catch {}
        }
      }
    }

    static string ProtectStatePath(string sharedDirectory, string fileId) {
      return Path.Combine(sharedDirectory, "lpac-protect-" + CanonicalProtectStateHash(fileId) + ".bin");
    }

    static string ProtectLedgerPath(string userDirectory, string profile) {
      return Path.Combine(userDirectory, profile + ".protect");
    }

    static void SavePrivateProtectionState(string statePath, PrivateProtectionState state) {
      WriteAtomicProtectBinary(statePath, delegate(BinaryWriter w) {
        w.Write("UFPR2");
        w.Write(2);
        w.Write(CanonicalProtectFileId(state.FileId));
        w.Write(state.CanonicalPath != null ? state.CanonicalPath : "");
        w.Write(state.OriginallyProtected);
        w.Write(state.AppliedByLauncher);
        w.Write(state.CopiedAces.Count);
        for (int i = 0; i < state.CopiedAces.Count; ++i) {
          w.Write(state.CopiedAces[i].Length);
          w.Write(state.CopiedAces[i]);
        }
        w.Write(state.Holders.Count);
        for (int i = 0; i < state.Holders.Count; ++i) {
          w.Write(state.Holders[i]);
        }
      });
    }

    static PrivateProtectionState LoadPrivateProtectionState(string statePath, string expectedFileId) {
      // Never gate behind File.Exists (which silently swallows EACCES/I/O failures as false).
      // Open directly via FileStream so ONLY confirmed FileNotFoundException returns null!
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(statePath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection state file: " + statePath);
        }
        stream = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (!((magic == "UFPR2" && ver == 2) || (magic == "UFPR1" && ver == 1))) {
          throw new IOException("Corrupt private protection state file");
        }
        var state = new PrivateProtectionState();
        state.FileId = CanonicalProtectFileId(r.ReadString());
        if (!String.IsNullOrEmpty(expectedFileId) &&
            !String.Equals(state.FileId, CanonicalProtectFileId(expectedFileId), StringComparison.Ordinal)) {
          throw new IOException("File-ID mismatch in private protection state file");
        }
        state.CanonicalPath = r.ReadString();
        state.OriginallyProtected = r.ReadBoolean();
        state.AppliedByLauncher = ver >= 2 ? r.ReadBoolean() : !state.OriginallyProtected;
        int aceCount = r.ReadInt32();
        if (aceCount < 0 || aceCount > 4096) throw new IOException("Invalid ACE count in private protection state");
        for (int i = 0; i < aceCount; ++i) {
          int len = r.ReadInt32();
          if (len < 4 || len > 65536) throw new IOException("Invalid ACE length in private protection state");
          byte[] raw = r.ReadBytes(len);
          if (raw.Length != len) throw new EndOfStreamException("Truncated ACE in private protection state");
          state.CopiedAces.Add(raw);
        }
        int holderCount = r.ReadInt32();
        if (holderCount < 0 || holderCount > 4096) throw new IOException("Invalid holder count in private protection state");
        for (int i = 0; i < holderCount; ++i) {
          state.Holders.Add(r.ReadString());
        }
        return state;
      }
    }

    static void SavePrivateProtectionLedger(string ledgerPath, string profile, string stateDirectory, List<PrivateProtectionEntry> entries) {
      if (String.IsNullOrEmpty(stateDirectory)) {
        throw new IOException("Cannot persist private protection ledger without a state directory");
      }
      WriteAtomicProtectBinary(ledgerPath, delegate(BinaryWriter w) {
        w.Write("UFPL2");
        w.Write(2);
        w.Write(profile);
        w.Write(stateDirectory);
        w.Write(entries.Count);
        for (int i = 0; i < entries.Count; ++i) {
          w.Write(entries[i].Path);
          w.Write(entries[i].FileId);
        }
      });
    }

    static List<PrivateProtectionEntry> LoadPrivateProtectionLedger(string ledgerPath, out string ledgerProfile, out string ledgerStateDir) {
      ledgerProfile = null;
      ledgerStateDir = "";
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(ledgerPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection ledger: " + ledgerPath);
        }
        stream = new FileStream(ledgerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (magic == "UFPL2" && ver == 2) {
          ledgerProfile = r.ReadString();
          ledgerStateDir = r.ReadString();
          if (String.IsNullOrEmpty(ledgerStateDir)) {
            throw new IOException("Private protection ledger missing state directory");
          }
        } else {
          throw new IOException("Unsupported or legacy private protection ledger without state directory: " + ledgerPath);
        }
        int count = r.ReadInt32();
        if (count < 0 || count > MaxJournalPathListCount) throw new IOException("Invalid entry count in private protection ledger");
        var list = new List<PrivateProtectionEntry>(count);
        for (int i = 0; i < count; ++i) {
          list.Add(new PrivateProtectionEntry { Path = r.ReadString(), FileId = r.ReadString() });
        }
        return list;
      }
    }

    static SafeFileHandle OpenProtectPinnedHandle(string targetPath, uint access, out int openErr) {
      openErr = 0;
      SafeFileHandle h = CreateFileW(
        targetPath,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (h.IsInvalid) {
        openErr = Marshal.GetLastWin32Error();
        h.Dispose();
        return null;
      }
      return h;
    }

    static bool VerifyPinnedHandleFileIdentityForProtect(SafeFileHandle handle, string expectedFileId, out bool isReparse, out bool isDir) {
      isReparse = false;
      isDir = false;
      FileBasicInfoStruct bi;
      if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out bi, (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct)))) return false;
      isReparse = (bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
      isDir = (bi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      if (isReparse) return false;
      if (String.IsNullOrEmpty(expectedFileId)) return true;
      string liveFid;
      bool repCheck;
      return TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFid, out repCheck) &&
        !repCheck && String.Equals(liveFid, expectedFileId, StringComparison.Ordinal);
    }

    static long ReadPinnedHandleChangeTimeForProtect(SafeFileHandle handle, string path) {
      FileBasicInfoStruct bi;
      if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out bi, (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct)))) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to read ChangeTime on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if ((bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        throw new IOException("Reparse point in private protection target: " + path);
      }
      return bi.ChangeTime;
    }

    static bool TryOpenProtectById(string targetPath, string targetFid, out SafeFileHandle pinned, out ByIdOpenStatus status) {
      return TryOpenPinnedHandleByNtfsFileId(targetPath, targetFid, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out pinned, out status);
    }

    static void AcquirePrivateRootProtections(string sharedDirectory, string userDirectory, string profile,
        SecurityIdentifier principal, string workspace, string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null || deniedFileIds == null) return;
      var targets = new List<PrivateProtectionEntry>();
      var seenFids = new Dictionary<string, bool>(StringComparer.Ordinal);
      for (int i = 0; i < effectiveDenied.Length && i < deniedFileIds.Length; ++i) {
        string target = effectiveDenied[i];
        string fid = deniedFileIds[i];
        if (String.IsNullOrEmpty(target) || String.IsNullOrEmpty(fid)) continue;
        if (!IsTopLevelPrivateBeneathGrantedRoot(target, effectiveDenied, workspace, readPaths)) continue;
        string canonicalFid = CanonicalProtectFileId(fid);
        if (!seenFids.ContainsKey(canonicalFid)) {
          seenFids[canonicalFid] = true;
          targets.Add(new PrivateProtectionEntry { Path = target, FileId = fid });
        }
      }
      if (targets.Count == 0) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      var principalOnly = new List<SecurityIdentifier>();
      if (principal != null) principalOnly.Add(principal);
      SavePrivateProtectionLedger(ProtectLedgerPath(userDirectory, profile), profile, sharedDirectory, targets);
      for (int i = 0; i < targets.Count; ++i) {
        string targetPath = targets[i].Path;
        string targetFid = targets[i].FileId;
        string fidHash = CanonicalProtectStateHash(targetFid);
        string statePath = ProtectStatePath(sharedDirectory, targetFid);
        Serialized("Path-Protect-" + fidHash, delegate {
          int openErr;
          using (SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr)) {
            if (handle == null) {
              throw new IOException("Failed to open pinned handle for private protection on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
            }
            bool isRep, isDir;
            bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
            if (isRep) throw new IOException("Reparse point in private protection target: " + targetPath);
            if (!okFid) throw new IOException("File-ID mismatch protecting private target: " + targetPath);
            bool completed = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
              long preChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
              PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
              bool hadCommittedState = state != null && (state.OriginallyProtected || state.AppliedByLauncher);
              IntPtr owner, group, oldDacl, sacl, sd;
              uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out owner, out group, out oldDacl, out sacl, out sd);
              if (err != 0) {
                throw new IOException("Failed to inspect DACL before private protection on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
              }
              bool currentlyProtected;
              List<byte[]> beforeAllAces;
              var explicitAces = new List<byte[]>();
              var copiedAces = new List<byte[]>();
              try {
                if (oldDacl == IntPtr.Zero) {
                  throw new IOException("Cannot protect private target with NULL DACL: " + targetPath);
                }
                currentlyProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                beforeAllAces = SnapshotAllRawAcesFailClosed(oldDacl, targetPath);
                if (!currentlyProtected) {
                  for (int a = 0; a < beforeAllAces.Count; ++a) {
                    byte[] orig = beforeAllAces[a];
                    bool isInherited = (orig[1] & INHERITED_ACE) != 0;
                    bool isOwnAllow = orig[0] == ACCESS_ALLOWED_ACE_TYPE && RawAceMatchesAnySid(orig, principalOnly);
                    if (isOwnAllow) continue;
                    byte[] copy = new byte[orig.Length];
                    Buffer.BlockCopy(orig, 0, copy, 0, orig.Length);
                    if (!isInherited) {
                      explicitAces.Add(copy);
                    } else {
                      copy[1] = (byte)(copy[1] & unchecked((byte)~INHERITED_ACE));
                      copiedAces.Add(copy);
                    }
                  }
                }
              } finally {
                if (sd != IntPtr.Zero) LocalFree(sd);
              }
              if (currentlyProtected) {
                if (state == null) {
                  state = new PrivateProtectionState {
                    FileId = CanonicalProtectFileId(targetFid),
                    CanonicalPath = CanonicalTargetPath(targetPath),
                    OriginallyProtected = true,
                    AppliedByLauncher = false,
                    CopiedAces = new List<byte[]>(),
                  };
                  state.Holders.Add(profile);
                } else if (!hadCommittedState && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  // Previous attempt wrote only a provisional state before OCC detected an external writer protecting the DACL.
                  state.OriginallyProtected = true;
                  state.AppliedByLauncher = false;
                  state.CopiedAces = new List<byte[]>();
                } else {
                  if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                }
                SavePrivateProtectionState(statePath, state);
                completed = true;
                break;
              }
              bool createdProvisionalOnly = state == null;
              if (state == null) {
                state = new PrivateProtectionState {
                  FileId = CanonicalProtectFileId(targetFid),
                  CanonicalPath = CanonicalTargetPath(targetPath),
                  OriginallyProtected = false,
                  AppliedByLauncher = false,
                  CopiedAces = copiedAces,
                };
                state.Holders.Add(profile);
              } else {
                if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                if (!state.OriginallyProtected) {
                  state.CopiedAces = copiedAces;
                }
              }
              // Single-snapshot OCC: persist provisional exact copiedAces before SetSecurityInfo,
              // then verify ChangeTime + live DACL match our single snapshot before writing.
              SavePrivateProtectionState(statePath, state);
              var newAces = new List<byte[]>(explicitAces.Count + copiedAces.Count);
              newAces.AddRange(explicitAces);
              newAces.AddRange(copiedAces);
              IntPtr newAcl = BuildAclFromRawAces(newAces);
              bool occConflict = false;
              try {
                long checkChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
                IntPtr cOwner, cGroup, cDacl, cSacl, cSd;
                uint cErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out cOwner, out cGroup, out cDacl, out cSacl, out cSd);
                if (cErr != 0) {
                  throw new IOException("Failed to re-verify DACL before protecting " + targetPath + ": " + new Win32Exception((int)cErr).Message, new Win32Exception((int)cErr));
                }
                try {
                  bool cProtected = ReadDescriptorProtectedFailClosed(cSd, targetPath);
                  if (checkChangeTime != preChangeTime || cProtected != currentlyProtected ||
                      cDacl == IntPtr.Zero || !RawAceListsEqualExact(beforeAllAces, SnapshotAllRawAcesFailClosed(cDacl, targetPath))) {
                    occConflict = true;
                  }
                } finally {
                  if (cSd != IntPtr.Zero) LocalFree(cSd);
                }
                if (!occConflict) {
                  uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    IntPtr.Zero, IntPtr.Zero, newAcl, IntPtr.Zero);
                  if (setErr != 0) {
                    throw new IOException("Failed to protect DACL on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                  }
                  state.AppliedByLauncher = true;
                  SavePrivateProtectionState(statePath, state);
                }
              } finally {
                Marshal.FreeHGlobal(newAcl);
              }
              if (occConflict) {
                if (createdProvisionalOnly && !state.AppliedByLauncher && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  DeleteProtectFileStrict(statePath);
                }
                continue;
              }
              IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
              uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
              if (vErr != 0) {
                throw new IOException("Failed to verify protected DACL on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
              }
              try {
                if (!ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                  throw new IOException("Protected DACL flag did not persist on " + targetPath);
                }
                if (DaclAllowsAnyAppContainerSid(vDacl, forbidden, targetPath)) {
                  throw new IOException("Private target retains AppContainer ALLOW ACE after protection on " + targetPath);
                }
              } finally {
                if (vSd != IntPtr.Zero) LocalFree(vSd);
              }
              completed = true;
              break;
            }
            if (!completed) {
              throw new IOException("Concurrent ACL updates prevented protecting private target: " + targetPath);
            }
          }
        });
      }
    }

    static void VerifySingleHandleNoAppContainerAllow(SafeFileHandle handle, string path, string expectedFid, List<SecurityIdentifier> forbidden, out bool isDir) {
      bool isRep;
      bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, expectedFid, out isRep, out isDir);
      if (isRep) throw new IOException("Reparse point in private target verification: " + path);
      if (!okFid) throw new IOException("File-ID mismatch in private target verification: " + path);
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        throw new IOException("Failed to verify private DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (DaclAllowsAnyAppContainerSid(dacl, forbidden, path)) {
          throw new IOException("Private target retains effective AppContainer ALLOW ACE before launch: " + path);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyPrivateRootsNoAppContainerAllow(SecurityIdentifier principal, string workspace,
        string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      for (int i = 0; i < effectiveDenied.Length; ++i) {
        string root = effectiveDenied[i];
        string fid = (deniedFileIds != null && i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i])) ? deniedFileIds[i] : null;
        if (String.IsNullOrEmpty(root)) continue;
        bool isDir = false;
        int openErr;
        using (SafeFileHandle handle = OpenProtectPinnedHandle(root, READ_CONTROL | FILE_READ_ATTRIBUTES, out openErr)) {
          if (handle == null) {
            if ((openErr == 2 || openErr == 3) && String.IsNullOrEmpty(fid)) continue;
            throw new IOException("Failed to verify private root DACL on " + root + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          VerifySingleHandleNoAppContainerAllow(handle, root, fid, forbidden, out isDir);
        }
        if (isDir && IsBeneathAnyGrantedRoot(root, workspace, readPaths)) {
          var pending = new Stack<string>();
          pending.Push(root);
          while (pending.Count > 0) {
            foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
              if ((child.Attributes & FileAttributes.ReparsePoint) != 0) {
                throw new IOException("Private reparse point");
              }
              int chErr;
              using (SafeFileHandle ch = OpenProtectPinnedHandle(child.FullName, READ_CONTROL | FILE_READ_ATTRIBUTES, out chErr)) {
                if (ch == null) {
                  throw new IOException("Failed to verify private descendant DACL on " + child.FullName + ": " + new Win32Exception(chErr).Message, new Win32Exception(chErr));
                }
                bool childIsDir;
                VerifySingleHandleNoAppContainerAllow(ch, child.FullName, null, forbidden, out childIsDir);
              }
              if (child is DirectoryInfo) pending.Push(child.FullName);
            }
          }
        }
      }
    }

    static void ReleasePrivateRootProtections(string sharedDirectory, string userDirectory, string profile) {
      if (String.IsNullOrEmpty(userDirectory) || String.IsNullOrEmpty(profile)) return;
      string ledgerPath = ProtectLedgerPath(userDirectory, profile);
      string ledgerProfile;
      string ledgerStateDir;
      List<PrivateProtectionEntry> entries = LoadPrivateProtectionLedger(ledgerPath, out ledgerProfile, out ledgerStateDir);
      if (entries == null) return;
      if (String.IsNullOrEmpty(ledgerStateDir)) {
        throw new IOException("Private protection ledger missing state directory: " + ledgerPath);
      }
      Exception failure = null;
      for (int i = entries.Count - 1; i >= 0; --i) {
        string targetPath = entries[i].Path;
        string targetFid = entries[i].FileId;
        if (String.IsNullOrEmpty(targetFid)) continue;
        string fidHash = CanonicalProtectStateHash(targetFid);
        try {
          Serialized("Path-Protect-" + fidHash, delegate {
            // Inspect and resolve state strictly INSIDE the per-target mutex, opening
            // directly without File.Exists so access/I/O failures NEVER discard the ledger!
            FileAttributes dirAttrs = File.GetAttributes(ledgerStateDir);
            if ((dirAttrs & FileAttributes.Directory) == 0 || (dirAttrs & FileAttributes.ReparsePoint) != 0) {
              throw new IOException("Private protection state directory invalid or reparse: " + ledgerStateDir);
            }
            string statePath = ProtectStatePath(ledgerStateDir, targetFid);
            PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
            if (state == null) return;
            if (!state.Holders.Remove(profile)) return;
            if (state.Holders.Count > 0) {
              SavePrivateProtectionState(statePath, state);
              return;
            }
            if (!state.OriginallyProtected) {
              int openErr;
              SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr);
              bool needById = false;
              Exception directErr = null;
              if (handle == null) {
                needById = true;
                if (openErr == 5) directErr = new UnauthorizedAccessException("Access denied restoring DACL inheritance on " + targetPath);
                else if (openErr != 2 && openErr != 3) directErr = new IOException("Failed to open handle restoring DACL inheritance on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
              } else {
                bool isRep, isDir;
                bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
                if (isRep || !okFid) {
                  handle.Dispose();
                  handle = null;
                  needById = true;
                }
              }
              if (needById) {
                SafeFileHandle pinned;
                ByIdOpenStatus status;
                if (TryOpenProtectById(targetPath, targetFid, out pinned, out status)) {
                  handle = pinned;
                } else if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                  DeleteProtectFileStrict(statePath);
                  return;
                } else {
                  if (directErr != null) throw directErr;
                  throw new IOException("Failed to locate private target by File-ID while restoring DACL inheritance on " + targetPath + " (" + status + ")");
                }
              }
              using (handle) {
                IntPtr owner, group, curDacl, sacl, sd;
                uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out owner, out group, out curDacl, out sacl, out sd);
                if (err != 0) {
                  throw new IOException("Failed to read DACL while restoring inheritance on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
                }
                bool isProtected;
                var remainingExplicit = new List<byte[]>();
                try {
                  isProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                  if (isProtected) {
                    if (curDacl == IntPtr.Zero) {
                      throw new IOException("Protected private target unexpectedly has NULL DACL during restoration on " + targetPath);
                    }
                    bool[] matchedCopied = new bool[state.CopiedAces.Count];
                    List<byte[]> curAces = SnapshotAllRawAcesFailClosed(curDacl, targetPath);
                    for (int a = 0; a < curAces.Count; ++a) {
                      byte[] raw = curAces[a];
                      if ((raw[1] & INHERITED_ACE) != 0) continue;
                      bool wasCopied = false;
                      for (int j = 0; j < state.CopiedAces.Count; ++j) {
                        if (!matchedCopied[j] && AceBytesEqual(raw, state.CopiedAces[j])) {
                          matchedCopied[j] = true;
                          wasCopied = true;
                          break;
                        }
                      }
                      if (!wasCopied) remainingExplicit.Add(raw);
                    }
                  }
                } finally {
                  if (sd != IntPtr.Zero) LocalFree(sd);
                }
                if (isProtected) {
                  IntPtr restoredAcl = BuildAclFromRawAces(remainingExplicit);
                  try {
                    uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT,
                      DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                      IntPtr.Zero, IntPtr.Zero, restoredAcl, IntPtr.Zero);
                    if (setErr != 0) {
                      throw new IOException("Failed to restore unprotected DACL inheritance on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                    }
                  } finally {
                    Marshal.FreeHGlobal(restoredAcl);
                  }
                  IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
                  uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                    out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
                  if (vErr != 0) {
                    throw new IOException("Failed to verify restored DACL inheritance on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
                  }
                  try {
                    if (ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                      throw new IOException("DACL remained protected after restoration on " + targetPath);
                    }
                  } finally {
                    if (vSd != IntPtr.Zero) LocalFree(vSd);
                  }
                }
              }
            }
            DeleteProtectFileStrict(statePath);
          });
        } catch (Exception e) {
          if (failure == null) failure = e;
        }
      }
      if (failure != null) throw failure;
      DeleteProtectFileStrict(ledgerPath);
    }

    static void SweepOrphanPrivateProtections(string journalDir, string sharedDirectory) {
      if (String.IsNullOrEmpty(journalDir)) return;
      string[] protectFiles;
      try { protectFiles = Directory.GetFiles(journalDir, "*.protect"); }
      catch (DirectoryNotFoundException) { return; }
      for (int i = 0; i < protectFiles.Length; ++i) {
        string file = protectFiles[i];
        string profile = Path.GetFileNameWithoutExtension(file);
        if (String.IsNullOrEmpty(profile)) continue;
        string aclPath = Path.Combine(journalDir, profile + ".acl");
        if (File.Exists(aclPath)) continue;
        ReleasePrivateRootProtections(sharedDirectory, journalDir, profile);
      }
    }

    // Resolve ONE canonical effective private-root exclusion list shared
    // identically by BOTH preflight verification in Run() AND DACL/journal
    // provisioning in Provision(). NEVER drop external privateRoots for LPAC:
    // an external directory or descendant can grant read access to
    // ALL RESTRICTED APPLICATION PACKAGES (S-1-15-2-2), ALL APPLICATION
    // PACKAGES (S-1-15-2-1), Everyone, or a NULL DACL, so EVERY privateRoot
    // (inside AND outside workspace) MUST receive both descendant verification
    // and explicit inheritable DENY ACEs.
    static string SafeDedupPathKey(string path) {
      if ((Directory.Exists(path) || File.Exists(path)) &&
          (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) {
        return "REPARSE:" + PreserveExactFullPath(path);
      }
      return ComputePathStateHash(path);
    }

    static string[] ResolveEffectiveDeniedPaths(string[] denied, string workspace, string sharedDirectory, string userDirectory) {
      var deniedList = new List<string>();
      var seen = new HashSet<string>(StringComparer.Ordinal);
      if (denied != null) {
        for (int i = 0; i < denied.Length; ++i) {
          if (String.IsNullOrEmpty(denied[i])) continue;
          string canonical = SafeDedupPathKey(denied[i]);
          if (seen.Add(canonical)) deniedList.Add(denied[i]);
        }
      }
      if (!String.IsNullOrEmpty(sharedDirectory) && IsSameOrDescendant(workspace, sharedDirectory)) {
        string canonical = SafeDedupPathKey(sharedDirectory);
        if (seen.Add(canonical)) deniedList.Add(sharedDirectory);
      }
      if (!String.IsNullOrEmpty(userDirectory) && IsSameOrDescendant(workspace, userDirectory)) {
        string canonical = SafeDedupPathKey(userDirectory);
        if (seen.Add(canonical)) deniedList.Add(userDirectory);
      }
      return deniedList.ToArray();
    }

    static void Provision(Resources resources, string sharedDirectory, string userDirectory, string legacyDirectory,
                          string profile, SecurityIdentifier principal, bool app, string workspace, bool readOnly,
                          string[] effectiveDenied, string[] readPaths) {
      Serialized("", delegate {
        string journalDir = UserJournalDirectory(userDirectory);
        SweepStaleJournals(journalDir, sharedDirectory, userDirectory);
        SweepStaleJournals(userDirectory, sharedDirectory, userDirectory, true);
        if (!String.Equals(CanonicalTargetPath(userDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal)) {
          SweepOrphanSharedStates(userDirectory, sharedDirectory);
        }
        if (!String.IsNullOrEmpty(legacyDirectory) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(userDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(journalDir), StringComparison.Ordinal)) {
          SweepStaleJournals(legacyDirectory, sharedDirectory, userDirectory);
          SweepOrphanSharedStates(legacyDirectory, sharedDirectory);
        }
        SweepOrphanSharedStates(sharedDirectory, userDirectory);
        bool setLabel = !app && !readOnly;
        SecurityIdentifier restrictedSandboxSid = !app ? principal : null;
        if (effectiveDenied == null) effectiveDenied = new string[0];
        if (readPaths == null) readPaths = new string[0];
        // [Pi R14 #5] Enforce the exact same MaxJournalPathListCount bound in
        // Provision as in Undo so Provision can NEVER emit a count Undo rejects!
        if (effectiveDenied.Length > MaxJournalPathListCount) {
          throw new IOException("Effective denied path list exceeds maximum journal capacity");
        }
        if (readPaths.Length > MaxJournalPathListCount) {
          throw new IOException("Extra read path list exceeds maximum journal capacity");
        }

        // [OC R12 #17 + DSH R15 #11] Capture verified File-IDs (128-bit
        // FILE_ID_INFO on ReFS & NTFS) for EVERY denied and extra-read target
        // BEFORE AcquirePathState so an I/O error during secondary capture NEVER
        // leaks a persisted workspace holder! Fail closed if ANY existing target
        // fails File-ID capture instead of silently recording "" and continuing!
        string[] deniedFileIds = new string[effectiveDenied.Length];
        string[] readPathFileIds = new string[readPaths.Length];
        for (int i = 0; i < effectiveDenied.Length; ++i) {
          if (String.IsNullOrEmpty(effectiveDenied[i])) {
            deniedFileIds[i] = "";
            continue;
          }
          string fid;
          bool targetExists;
          bool gotFid = TryGetNtfsFileIdentityStrict(effectiveDenied[i], null, out fid, out targetExists);
          if (targetExists && (!gotFid || String.IsNullOrEmpty(fid))) {
            throw new IOException("Cannot apply sandbox ACE to existing denied target without a verified NTFS/ReFS File-ID: " + effectiveDenied[i]);
          }
          deniedFileIds[i] = (gotFid && !String.IsNullOrEmpty(fid)) ? fid : "";
        }
        for (int i = 0; i < readPaths.Length; ++i) {
          if (String.IsNullOrEmpty(readPaths[i])) {
            readPathFileIds[i] = "";
            continue;
          }
          string fid;
          bool targetExists;
          bool gotFid = TryGetNtfsFileIdentityStrict(readPaths[i], null, out fid, out targetExists);
          if (targetExists && (!gotFid || String.IsNullOrEmpty(fid))) {
            throw new IOException("Cannot apply sandbox ACE to existing extra-read target without a verified NTFS/ReFS File-ID: " + readPaths[i]);
          }
          readPathFileIds[i] = (gotFid && !String.IsNullOrEmpty(fid)) ? fid : "";
        }

        SharedPathState sharedState = AcquirePathState(sharedDirectory, userDirectory, workspace, profile, setLabel, restrictedSandboxSid);
        var acquiredSecondaryNullStates = new List<KeyValuePair<string, string>>();
        FileSystemRights workspaceRights = readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify;
        bool skipWorkspaceAclResult = false;
        bool owned = false;
        try {
          if (setLabel && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId))) {
            throw new IOException("Cannot lower workspace integrity to Low without a verified NTFS File-ID for " + workspace);
          }
          bool skipWorkspaceAcl = !app && DaclAlreadyGrantsRestrictedAccess(workspace, workspaceRights, principal);
          skipWorkspaceAclResult = skipWorkspaceAcl;
          if (!skipWorkspaceAcl && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId))) {
            throw new IOException("Cannot apply workspace sandbox ACE without a verified NTFS/ReFS File-ID for " + workspace);
          }

          // [OC R12 #12 + OC R12 #13] Persist per-entry NULL-DACL flags alongside
          // each target's File-ID (NEVER uppercased pathname hashes!) AND coordinate
          // initially NULL-DACL secondary directories via File-ID-keyed shared state
          // across overlapping launches inside the rollback try/catch scope!
          bool[] deniedWasNullDacl = new bool[effectiveDenied.Length];
          bool[] readPathWasNullDacl = new bool[readPaths.Length];
          var acquiredSecondaryFileIds = new HashSet<string>(StringComparer.Ordinal);
          if (sharedState != null && !String.IsNullOrEmpty(sharedState.FileId)) {
            acquiredSecondaryFileIds.Add(sharedState.FileId);
          }
          for (int i = 0; i < effectiveDenied.Length; ++i) {
            string fid = deniedFileIds[i];
            if (String.IsNullOrEmpty(fid)) continue;
            if (sharedState != null && String.Equals(fid, sharedState.FileId, StringComparison.Ordinal)) {
              deniedWasNullDacl[i] = sharedState.WasNullDacl;
            } else {
              bool joinedState;
              deniedWasNullDacl[i] = AcquireSecondaryNullDaclStateIfNeeded(
                sharedDirectory, userDirectory, effectiveDenied[i], fid, profile,
                restrictedSandboxSid, !acquiredSecondaryFileIds.Contains(fid), out joinedState);
              if (joinedState && acquiredSecondaryFileIds.Add(fid)) {
                acquiredSecondaryNullStates.Add(new KeyValuePair<string, string>(effectiveDenied[i], fid));
              }
            }
          }
          for (int i = 0; i < readPaths.Length; ++i) {
            string fid = readPathFileIds[i];
            if (String.IsNullOrEmpty(fid)) continue;
            if (sharedState != null && String.Equals(fid, sharedState.FileId, StringComparison.Ordinal)) {
              readPathWasNullDacl[i] = sharedState.WasNullDacl;
            } else {
              bool joinedState;
              readPathWasNullDacl[i] = AcquireSecondaryNullDaclStateIfNeeded(
                sharedDirectory, userDirectory, readPaths[i], fid, profile,
                restrictedSandboxSid, !acquiredSecondaryFileIds.Contains(fid), out joinedState);
              if (joinedState && acquiredSecondaryFileIds.Add(fid)) {
                acquiredSecondaryNullStates.Add(new KeyValuePair<string, string>(readPaths[i], fid));
              }
            }
          }

          string originalLabel = setLabel ? sharedState.OriginalLabelSddl : "";
          string record = Path.Combine(journalDir, profile + ".acl");
          string pending = record + ".pending";
          using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
          using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
            writer.Write(profile); writer.Write(principal.Value); writer.Write(app);
            writer.Write(workspace); writer.Write(readOnly); writer.Write(effectiveDenied.Length);
            foreach (var path in effectiveDenied) writer.Write(path);
            foreach (var path in readPaths) writer.Write(path);
            writer.Write("");
            writer.Write(setLabel);
            writer.Write(originalLabel);
            writer.Write(skipWorkspaceAcl);
            // Legacy nullDaclPaths count = 0; v6 per-entry NULL-DACL flags below
            // replace uppercased pathname matching cleanly without Jobs/jobs collisions.
            writer.Write(0);
            writer.Write(sharedState.FileId != null ? sharedState.FileId : "");
            writer.Write(deniedFileIds.Length);
            foreach (var fid in deniedFileIds) writer.Write(fid != null ? fid : "");
            writer.Write(readPathFileIds.Length);
            foreach (var fid in readPathFileIds) writer.Write(fid != null ? fid : "");
            // v6 trailer: per-entry NULL-DACL flags (keyed alongside each File-ID)
            // + durable workspaceReleased flag (flipped true after ReleasePathState).
            writer.Write(sharedState.WasNullDacl);
            writer.Write(deniedWasNullDacl.Length);
            for (int i = 0; i < deniedWasNullDacl.Length; ++i) writer.Write(deniedWasNullDacl[i]);
            writer.Write(readPathWasNullDacl.Length);
            for (int i = 0; i < readPathWasNullDacl.Length; ++i) writer.Write(readPathWasNullDacl[i]);
            writer.Write(false);
            writer.Flush(); stream.Flush(true);
          }
          File.Move(pending, record);
          // [OC R9 #16] Hold ReadWrite with FileShare.Read so SweepStaleJournals
          // (FileShare.None) still observes ERROR_SHARING_VIOLATION (32) while this
          // launch is live and no writer/deleter can touch the journal, while a
          // concurrent second launch of CurrentUserSid() can read-only verify the
          // tracked AppContainer / restricted-token SID!
          var lease = new FileStream(record, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
          resources.Own(delegate { Serialized("", delegate {
            using (lease) { Undo(sharedDirectory, userDirectory, lease); }
            File.Delete(record);
          }); });
          owned = true;
        } catch {
          if (!owned) {
            for (int i = acquiredSecondaryNullStates.Count - 1; i >= 0; --i) {
              try {
                ReleaseSecondaryNullDaclState(sharedDirectory, userDirectory,
                  acquiredSecondaryNullStates[i].Key, profile, acquiredSecondaryNullStates[i].Value);
              } catch {}
            }
            try { ReleasePathState(sharedDirectory, userDirectory, workspace, profile, false, "", sharedState != null ? sharedState.FileId : null); } catch {}
          }
          throw;
        }
        {
          bool skipWorkspaceAcl = skipWorkspaceAclResult;
          if (app) {
            IntPtr createdSid;
            Marshal.ThrowExceptionForHR(CreateAppContainerProfile(profile, profile, profile, IntPtr.Zero, 0, out createdSid));
            FreeSid(createdSid);
            AcquirePrivateRootProtections(sharedDirectory, journalDir, profile, principal, workspace, effectiveDenied, deniedFileIds, readPaths);
          }
          int readIdx = 0;
          foreach (var path in readPaths) ChangeRule(path, principal, FileSystemRights.ReadAndExecute, AccessControlType.Allow, true, false, readPathFileIds[readIdx++]);
          if (!skipWorkspaceAcl) ChangeRule(workspace, principal, workspaceRights, AccessControlType.Allow, true, false, sharedState.FileId);
          int deniedIdx = 0;
          foreach (var path in effectiveDenied) ChangeRule(path, principal, FileSystemRights.FullControl, AccessControlType.Deny, true, false, deniedFileIds[deniedIdx++]);
          if (app) VerifyPrivateRootsNoAppContainerAllow(principal, workspace, effectiveDenied, deniedFileIds, readPaths);
          if (setLabel) SetLowIntegrityLabel(workspace, sharedState.FileId);
        }
      });
    }

    static void FreeSidArray(IntPtr array, uint count) {
      for (int i=0; i<count; ++i) LocalFree(Marshal.ReadIntPtr(array, i * IntPtr.Size));
      LocalFree(array);
    }
    static SecurityIdentifier WorkspaceCapability(string name) {
      IntPtr groups, caps; uint groupCount, capCount;
      Check(DeriveCapabilitySidsFromName(name, out groups, out groupCount, out caps, out capCount));
      try {
        if (capCount != 1) throw new IOException("Expected one workspace capability SID");
        return new SecurityIdentifier(Marshal.ReadIntPtr(caps));
      } finally { FreeSidArray(groups, groupCount); FreeSidArray(caps, capCount); }
    }
    static void Attribute(IntPtr list, int key, IntPtr data, int size) {
      Check(UpdateProcThreadAttribute(list, 0, (IntPtr)key, data, (IntPtr)size, IntPtr.Zero, IntPtr.Zero));
    }

    static readonly Regex StagedCancelSignalName = new Regex(
      @"\Acancel-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.sig\z",
      RegexOptions.CultureInvariant);

    static bool IsStrictCancelNonce(string value) {
      if (value == null || value.Length != 64) return false;
      for (int i = 0; i < 64; ++i) {
        char c = value[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
      }
      return true;
    }

    static void VerifyNoReparseAncestors(string fullPath) {
      string dir = Path.GetDirectoryName(fullPath);
      string root = Path.GetPathRoot(fullPath);
      string cursor = dir;
      while (!String.IsNullOrEmpty(cursor) && !String.Equals(cursor, root, StringComparison.OrdinalIgnoreCase)) {
        if ((File.GetAttributes(cursor) & FileAttributes.ReparsePoint) != 0)
          throw new IOException("Reparse point in launcher cancel cache directory");
        string parent = Path.GetDirectoryName(cursor);
        if (String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) break;
        cursor = parent;
      }
    }

    static bool IsStagedCancelSignalPath(string cancelFile, string stateDirectory) {
      if (String.IsNullOrEmpty(cancelFile) || String.IsNullOrEmpty(stateDirectory)) return false;
      string full = Path.GetFullPath(cancelFile);
      string parent = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(parent)) return false;
      string expectedCache = Path.GetFullPath(Path.Combine(stateDirectory, ".unitflow-launcher-cache"));
      if (!String.Equals(parent.TrimEnd('\\', '/'), expectedCache.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      string name = Path.GetFileName(full);
      return !String.IsNullOrEmpty(name) && StagedCancelSignalName.IsMatch(name);
    }

    static bool ConstantTimeEquals(byte[] a, byte[] b) {
      if (a == null || b == null || a.Length != b.Length) return false;
      int diff = 0;
      for (int i = 0; i < a.Length; ++i) {
        diff |= a[i] ^ b[i];
      }
      return diff == 0;
    }

    static bool IsVerifiedCancelSignalPresent(string cancelFile, string expectedNonce, string stateDirectory) {
      if (!IsStrictCancelNonce(expectedNonce) || !IsStagedCancelSignalPath(cancelFile, stateDirectory)) {
        return false;
      }
      string full = Path.GetFullPath(cancelFile);
      using (SafeFileHandle handle = CreateFileW(
        full,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          return false;
        }
        try {
          VerifyNoReparseAncestors(full);
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) return false;
          if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
          if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
          if (info.NumberOfLinks != 1) return false;
          long fileSize = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
          if (fileSize != 64) return false;
          byte[] raw = ReadAllBytesFromHandle(handle, 64);
          if (raw.Length != 64) return false;
          byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedNonce);
          return ConstantTimeEquals(raw, expectedBytes);
        } catch (IOException) {
          return false;
        } catch (UnauthorizedAccessException) {
          return false;
        }
      }
    }

    public static int Run(string tier, string workspace, bool readOnly, string[] denied, string program, string command, string cwd, string stateDirectory, string[] readPaths) {
      // Strip internal launcher staging and host graceful-cancel env vars so the
      // confined child process never observes the payload or cancel channel.
      Environment.SetEnvironmentVariable("UNITFLOW_WIN_PAYLOAD", null);
      Environment.SetEnvironmentVariable("UNITFLOW_WIN_CS", null);
      string rawCancelFile = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE");
      string rawCancelNonce = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE");
      if (rawCancelFile != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE", null);
      if (rawCancelNonce != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE", null);
      string cancelFile = null;
      string cancelNonce = null;
      if (!String.IsNullOrEmpty(rawCancelFile) && !String.IsNullOrEmpty(rawCancelNonce) &&
          IsStrictCancelNonce(rawCancelNonce) && IsStagedCancelSignalPath(rawCancelFile, stateDirectory)) {
        cancelFile = Path.GetFullPath(rawCancelFile);
        cancelNonce = rawCancelNonce;
      }
      bool app = tier == "appcontainer-lpac-job";
      if (!app && tier != "restricted-token-acl-job") throw new ArgumentException("Unknown Windows tier");
      if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
        return 0;
      }
      using (var r = new Resources()) {
        string profile = "UnitFlow." + Guid.NewGuid().ToString("N");
        IntPtr sid, token = IntPtr.Zero;
        SecurityIdentifier principal;
        if (app) {
          Marshal.ThrowExceptionForHR(DeriveAppContainerSidFromAppContainerName(profile, out sid));

          r.Own(delegate { FreeSid(sid); });
          principal = new SecurityIdentifier(sid);
          var prevOwnAppSids = currentLaunchOwnAppContainerSids;
          var ownAppSids = new List<SecurityIdentifier>();
          var ownProfileSid = new SecurityIdentifier(sid);
          if (IsNonBroadAppContainerOrCapabilitySid(ownProfileSid)) ownAppSids.Add(ownProfileSid);
          if (IsNonBroadAppContainerOrCapabilitySid(principal) && !IsSidInList(principal, ownAppSids)) {
            ownAppSids.Add(principal);
          }
          currentLaunchOwnAppContainerSids = ownAppSids;
          r.Own(delegate { currentLaunchOwnAppContainerSids = prevOwnAppSids; });
        } else {
          principal = TryDeriveRestrictedTokenSid(profile);
          if (principal == null) {
            throw new IOException("Failed to derive synthetic restricted-token SID for profile " + profile);
          }
          var prevOwnRestrictedSid = currentLaunchOwnRestrictedSid;
          currentLaunchOwnRestrictedSid = principal;
          r.Own(delegate { currentLaunchOwnRestrictedSid = prevOwnRestrictedSid; });
          sid = r.Sid(principal);
          IntPtr original;
          Check(OpenProcessToken(GetCurrentProcess(), 0x008b, out original)); r.Own(delegate { CloseHandle(original); });
          // Restrict every access check, including reads. RESTRICTED_CODE lets
          // system DLLs with the OS restricted-code read ACE load normally.
          var restricted = new [] { new SidAttributes { sid = sid }, new SidAttributes {
            sid = r.Sid(new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null)) } };
          Check(CreateRestrictedToken(original, 1, 0, IntPtr.Zero, 0, IntPtr.Zero, restricted.Length, restricted, out token));
          r.Own(delegate { CloseHandle(token); });
          var integrity = new SecurityIdentifier("S-1-16-4096");
          var label = new TokenMandatoryLabel { label = new SidAttributes { sid = r.Sid(integrity), attributes = 0x20 } };
          Check(SetTokenInformation(token, 25, ref label, Marshal.SizeOf(typeof(TokenMandatoryLabel))));
        }
        bool needsIntegrityLabelLock = !app && !readOnly;
        string sharedDirectory = SharedGrantsDirectory(workspace, needsIntegrityLabelLock);
        string userDirectory = UserGrantsDirectory();
        string[] effectiveDenied = ResolveEffectiveDeniedPaths(denied, workspace, sharedDirectory, userDirectory);
        // Refuse ALL private trees (inside AND outside workspace, for BOTH
        // LPAC and restricted-token tiers) with reparse points or protected
        // descendant DACLs: they cannot inherit the private-root DENY reliably.
        foreach (string path in effectiveDenied) {
          if (String.IsNullOrEmpty(path)) continue;
          bool isDir = Directory.Exists(path);
          bool isFile = !isDir && File.Exists(path);
          if (!isDir && !isFile) continue;
          if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Private reparse point");
          if (!isDir) continue;
          var pending = new Stack<string>(); pending.Push(path);
          while (pending.Count > 0) {
            foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
              if ((child.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Private reparse point");
              var dir = child as DirectoryInfo;
              if ((dir != null ? (FileSystemSecurity)dir.GetAccessControl() : ((FileInfo)child).GetAccessControl()).AreAccessRulesProtected)
                throw new IOException("Private object has protected DACL");
              if (dir != null) pending.Push(child.FullName);
            }
          }
        }
        Provision(r, sharedDirectory, userDirectory, Path.Combine(stateDirectory, ".unitflow-windows-grants"),
          profile, principal, app, workspace, readOnly, effectiveDenied, readPaths);

        var start = new ExtendedStartup(); start.startup.size = Marshal.SizeOf(typeof(ExtendedStartup));
        start.startup.flags = 0x100;
        IntPtr listBytes = IntPtr.Zero;
        int count = app ? 4 : 2;
        InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref listBytes);
        start.attributes = r.Buffer(listBytes.ToInt32());
        Check(InitializeProcThreadAttributeList(start.attributes, count, 0, ref listBytes));
        r.Own(delegate { DeleteProcThreadAttributeList(start.attributes); });
        if (app) {
          var capEntries = new List<SecurityIdentifier>();
          // Allow read-only OS registry lookups (e.g. PowerShell/CLR runtime config) and
          // ETW provider registration (e.g. pwsh PSEtwLogProvider) inside LPAC while
          // keeping ALL_APPLICATION_PACKAGES opt-out (LPAC) and per-invocation workspace
          // ACL ownership strictly bound to the unique Package SID `principal` (in Capabilities.sid).
          capEntries.Add(WorkspaceCapability("registryRead"));
          capEntries.Add(WorkspaceCapability("lpacInstrumentation"));
          int stride = Marshal.SizeOf(typeof(SidAttributes));
          IntPtr cap = r.Buffer(checked(stride * capEntries.Count));
          for (int k = 0; k < capEntries.Count; ++k) {
            var entry = new SidAttributes { sid = r.Sid(capEntries[k]), attributes = 4u }; // SE_GROUP_ENABLED
            Marshal.StructureToPtr(entry, IntPtr.Add(cap, checked(k * stride)), false);
          }
          var caps = new Capabilities { sid = sid, capabilities = cap, count = (uint)capEntries.Count };
          int size = Marshal.SizeOf(typeof(Capabilities));
          IntPtr p = r.Buffer(size); Marshal.StructureToPtr(caps, p, false);
          Attribute(start.attributes, 0x20009, p, size);
          IntPtr lpac = r.Buffer(4); Marshal.WriteInt32(lpac, 1);
          Attribute(start.attributes, 0x2000f, lpac, 4);
        }
        IntPtr stdio = r.Buffer(3 * IntPtr.Size);
        for (int i = 0; i < 3; i++) {
          IntPtr duplicate;
          Check(DuplicateHandle(GetCurrentProcess(), GetStdHandle(-10-i), GetCurrentProcess(), out duplicate, 0, true, 2));
          r.Own(delegate { CloseHandle(duplicate); });
          Marshal.WriteIntPtr(stdio, i * IntPtr.Size, duplicate);
        }
        start.startup.stdin = Marshal.ReadIntPtr(stdio);
        start.startup.stdout = Marshal.ReadIntPtr(stdio, IntPtr.Size);
        start.startup.stderr = Marshal.ReadIntPtr(stdio, 2 * IntPtr.Size);
        Attribute(start.attributes, 0x20002, stdio, 3 * IntPtr.Size);
        IntPtr job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
        r.Own(delegate { CloseHandle(job); });
        var limits = new Limits(); limits.basic.flags = 0x2000;
        Check(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Limits))));
        IntPtr jobs = r.Buffer(IntPtr.Size); Marshal.WriteIntPtr(jobs, job);
        // Atomic job membership at CreateProcess, with no unassigned child window.
        Attribute(start.attributes, 0x2000d, jobs, IntPtr.Size);
        if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
          return 0;
        }
        ProcessInfo pi;
        var cmd = new StringBuilder(command);
        const uint flags = 0x08080000; // CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT
        Check(app ? CreateProcessW(program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi) :
          CreateProcessAsUserW(token, program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi));
        r.Own(delegate { CloseHandle(pi.process); }); CloseHandle(pi.thread);
        bool cancelled = false;
        if (cancelFile != null) {
          while (true) {
            uint waitStatus = WaitForSingleObject(pi.process, 50u);
            if (waitStatus == 0u) break;
            if (waitStatus != 258u) Check(false);
            if (IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
              cancelled = true;
              if (!TerminateJobObject(job, 0u)) {
                int termErr = Marshal.GetLastWin32Error();
                uint checkStatus = WaitForSingleObject(pi.process, 0u);
                if (checkStatus != 0u) {
                  throw new IOException("Failed to terminate sandboxed job on cancel: " + new Win32Exception(termErr).Message, new Win32Exception(termErr));
                }
              }
              uint cancelWait = WaitForSingleObject(pi.process, 5000u);
              if (cancelWait == 258u) {
                throw new IOException("Timed out waiting for sandboxed process termination after cancel");
              }
              if (cancelWait != 0u) {
                Check(false);
              }
              break;
            }
          }
        } else {
          Check(WaitForSingleObject(pi.process, UInt32.MaxValue) == 0u);
        }
        if (cancelled) return 0;
        uint result; Check(GetExitCodeProcess(pi.process, out result)); return unchecked((int)result);
      }
    }

    static readonly byte[] BinaryPayloadMagic = Encoding.ASCII.GetBytes("UFWL1BIN");
    static readonly Regex StagedBinaryPayloadName = new Regex(
      @"\Apayload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin\z",
      RegexOptions.CultureInvariant);
    static readonly Regex StagedJsonPayloadName = new Regex(
      @"\Apayload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json\z",
      RegexOptions.CultureInvariant);

    sealed class ParsedLauncherPayload {
      public string Tier;
      public string Workspace;
      public bool ReadOnly;
      public string[] Denied;
      public string Program;
      public string Command;
      public string Cwd;
      public string StateDirectory;
      public string[] ReadPaths;
    }

    static bool IsStagedPayloadPath(string payloadFile, Regex namePattern) {
      if (String.IsNullOrEmpty(payloadFile)) return false;
      string full = Path.GetFullPath(payloadFile);
      string dir = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(dir)) return false;
      if (!String.Equals(Path.GetFileName(dir), ".unitflow-launcher-cache", StringComparison.OrdinalIgnoreCase))
        return false;
      if (!namePattern.IsMatch(Path.GetFileName(full)))
        return false;
      string cursor = dir;
      string root = Path.GetPathRoot(full);
      while (!String.IsNullOrEmpty(cursor) && !String.Equals(cursor, root, StringComparison.OrdinalIgnoreCase)) {
        if ((File.GetAttributes(cursor) & FileAttributes.ReparsePoint) != 0)
          throw new IOException("Reparse point in launcher payload cache directory");
        string parent = Path.GetDirectoryName(cursor);
        if (String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) break;
        cursor = parent;
      }
      return true;
    }

    static bool IsStagedBinaryPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, StagedBinaryPayloadName);
    }

    static bool IsStagedJsonPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, StagedJsonPayloadName);
    }

    static void VerifyPayloadParentMatchesStateDir(string payloadFile, string stateDirectory) {
      if (String.IsNullOrEmpty(stateDirectory))
        throw new IOException("Invalid launcher payload state directory");
      string actualParent = CanonicalTargetPath(Path.GetDirectoryName(Path.GetFullPath(payloadFile)));
      string expectedParent = CanonicalTargetPath(Path.Combine(stateDirectory, ".unitflow-launcher-cache"));
      if (!String.Equals(actualParent, expectedParent, StringComparison.Ordinal))
        throw new IOException("Launcher payload file does not belong to payload stateDirectory");
    }

    static byte[] ReadAllBytesFromHandle(SafeFileHandle handle, int maxBytes) {
      using (var ms = new MemoryStream()) {
        byte[] buf = new byte[8192];
        while (true) {
          uint bytesRead;
          if (!ReadFile(handle, buf, (uint)buf.Length, out bytesRead, IntPtr.Zero)) {
            int err = Marshal.GetLastWin32Error();
            throw new IOException("Failed to read launcher payload handle: " + new Win32Exception(err).Message, new Win32Exception(err));
          }
          if (bytesRead == 0) break;
          if (ms.Length + bytesRead > maxBytes)
            throw new IOException("Launcher payload exceeds maximum allowed size");
          ms.Write(buf, 0, (int)bytesRead);
        }
        return ms.ToArray();
      }
    }

    static string ReadUtf8(BinaryReader r) {
      int len = r.ReadInt32();
      if (len < 0 || len > 1048576) throw new IOException("Invalid launcher payload length");
      byte[] bytes = r.ReadBytes(len);
      if (bytes.Length != len) throw new EndOfStreamException("Truncated launcher payload");
      return Encoding.UTF8.GetString(bytes);
    }
    static string[] ReadUtf8Array(BinaryReader r) {
      int count = r.ReadInt32();
      if (count < 0 || count > MaxPayloadPathListCount) throw new IOException("Invalid launcher payload array");
      string[] items = new string[count];
      for (int i = 0; i < count; ++i) items[i] = ReadUtf8(r);
      return items;
    }
    static ParsedLauncherPayload ParseBinaryPayload(byte[] raw) {
      if (raw == null || raw.Length < BinaryPayloadMagic.Length + 4)
        throw new IOException("Invalid launcher payload header");
      for (int i = 0; i < BinaryPayloadMagic.Length; ++i) {
        if (raw[i] != BinaryPayloadMagic[i])
          throw new IOException("Invalid launcher payload magic header");
      }
      using (var ms = new MemoryStream(raw, BinaryPayloadMagic.Length, raw.Length - BinaryPayloadMagic.Length, false))
      using (var reader = new BinaryReader(ms, Encoding.UTF8)) {
        int version = reader.ReadInt32();
        if (version != 1) throw new IOException("Unsupported launcher payload version");
        string tier = ReadUtf8(reader);
        if (tier != "appcontainer-lpac-job" && tier != "restricted-token-acl-job")
          throw new IOException("Invalid launcher payload tier");
        string workspace = ReadUtf8(reader);
        if (String.IsNullOrEmpty(workspace)) throw new IOException("Invalid launcher payload workspace");
        byte roByte = reader.ReadByte();
        if (roByte != 0 && roByte != 1) throw new IOException("Invalid launcher payload readOnly flag");
        bool readOnly = roByte != 0;
        string[] denied = ReadUtf8Array(reader);
        string program = ReadUtf8(reader);
        if (String.IsNullOrEmpty(program)) throw new IOException("Invalid launcher payload program");
        string command = ReadUtf8(reader);
        if (String.IsNullOrEmpty(command)) throw new IOException("Invalid launcher payload command");
        string cwd = ReadUtf8(reader);
        if (String.IsNullOrEmpty(cwd)) throw new IOException("Invalid launcher payload cwd");
        string stateDirectory = ReadUtf8(reader);
        if (String.IsNullOrEmpty(stateDirectory)) throw new IOException("Invalid launcher payload stateDirectory");
        string[] readPaths = ReadUtf8Array(reader);
        if (ms.Position != ms.Length) throw new IOException("Trailing bytes in launcher payload");
        return new ParsedLauncherPayload {
          Tier = tier,
          Workspace = workspace,
          ReadOnly = readOnly,
          Denied = denied,
          Program = program,
          Command = command,
          Cwd = cwd,
          StateDirectory = stateDirectory,
          ReadPaths = readPaths,
        };
      }
    }

    static ParsedLauncherPayload ConsumeStagedBinaryPayload(string payloadFile) {
      if (String.IsNullOrEmpty(payloadFile))
        throw new IOException("Invalid launcher payload file");
      if (!IsStagedBinaryPayloadPath(payloadFile))
        throw new IOException("Launcher payload file is not in launcher cache (.unitflow-launcher-cache staged binary payload)");
      // Open with GENERIC_READ | DELETE, zero FILE_SHARE_WRITE, and
      // FILE_FLAG_OPEN_REPARSE_POINT so full structural validation AND deletion
      // via SetFileInformationByHandle(FileDispositionInfo) are pinned to the
      // exact same validated file handle (never deleting by pathname).
      using (SafeFileHandle handle = CreateFileW(
        payloadFile,
        GENERIC_READ | DELETE_ACCESS,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          throw new IOException("Invalid launcher payload file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect launcher payload handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in launcher payload file");
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
          throw new IOException("Launcher payload path is a directory");
        if (fileInfo.NumberOfLinks != 1)
          throw new IOException("Launcher payload file failed regular single-link verification");
        long fileSize = ((long)fileInfo.FileSizeHigh << 32) | fileInfo.FileSizeLow;
        if (fileSize <= 0 || fileSize > 16 * 1024 * 1024)
          throw new IOException("Invalid launcher payload file size");
        byte[] raw = ReadAllBytesFromHandle(handle, 16 * 1024 * 1024);
        ParsedLauncherPayload parsed = ParseBinaryPayload(raw);
        VerifyPayloadParentMatchesStateDir(payloadFile, parsed.StateDirectory);
        var disposition = new FileDispositionInfoStruct { DeleteFile = true };
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disposition, (uint)Marshal.SizeOf(typeof(FileDispositionInfoStruct)))) {
          int delErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to mark staged payload file for deletion: " + new Win32Exception(delErr).Message, new Win32Exception(delErr));
        }
        return parsed;
      }
    }

    static ParsedLauncherPayload ConsumeStagedJsonEnvelope(string payloadFile, string expectedBase64Payload, out string verifiedBase64Payload) {
      if (String.IsNullOrEmpty(payloadFile))
        throw new IOException("Invalid staged launcher JSON payload");
      if (!IsStagedJsonPayloadPath(payloadFile))
        throw new IOException("Staged launcher JSON payload is not in launcher cache");
      // Open with GENERIC_READ | DELETE, zero FILE_SHARE_WRITE, and
      // FILE_FLAG_OPEN_REPARSE_POINT so full structural JSON + binary validation
      // AND deletion via SetFileInformationByHandle(FileDispositionInfo) are
      // pinned to the exact same validated file handle (never deleting by pathname).
      using (SafeFileHandle handle = CreateFileW(
        payloadFile,
        GENERIC_READ | DELETE_ACCESS,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          throw new IOException("Invalid staged launcher JSON payload: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect staged launcher JSON payload handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in staged launcher JSON payload");
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
          throw new IOException("Staged launcher JSON payload path is a directory");
        if (fileInfo.NumberOfLinks != 1)
          throw new IOException("Staged launcher JSON payload failed regular single-link verification");
        long fileSize = ((long)fileInfo.FileSizeHigh << 32) | fileInfo.FileSizeLow;
        if (fileSize <= 0 || fileSize > 16 * 1024 * 1024)
          throw new IOException("Invalid staged launcher JSON payload size");
        byte[] rawJsonBytes = ReadAllBytesFromHandle(handle, 16 * 1024 * 1024);
        string rawText;
        try {
          rawText = new UTF8Encoding(false, true).GetString(rawJsonBytes);
        } catch (DecoderFallbackException e) {
          throw new IOException("Invalid UTF-8 in staged launcher JSON payload", e);
        }
        StagedJsonEnvelope envelope = new SimpleJsonParser(rawText).ReadStagedJsonEnvelope();
        if (expectedBase64Payload != null &&
            !String.Equals(envelope.Base64Payload, expectedBase64Payload, StringComparison.Ordinal)) {
          throw new IOException("Staged launcher JSON payload mismatch between pinned file and caller argument");
        }
        ParsedLauncherPayload parsed = ParseBinaryPayload(Convert.FromBase64String(envelope.Base64Payload));
        VerifyPayloadParentMatchesStateDir(payloadFile, parsed.StateDirectory);
        var disposition = new FileDispositionInfoStruct { DeleteFile = true };
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disposition, (uint)Marshal.SizeOf(typeof(FileDispositionInfoStruct)))) {
          int delErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to mark staged payload file for deletion: " + new Win32Exception(delErr).Message, new Win32Exception(delErr));
        }
        verifiedBase64Payload = envelope.Base64Payload;
        return parsed;
      }
    }

    public static string ConsumeStagedJsonPayload(string payloadFile) {
      string verifiedBase64;
      ConsumeStagedJsonEnvelope(payloadFile, null, out verifiedBase64);
      return verifiedBase64;
    }

    public static string ConsumeStagedJsonPayload(string payloadFile, string base64Payload) {
      if (String.IsNullOrEmpty(base64Payload))
        throw new IOException("Invalid staged launcher JSON payload");
      string verifiedBase64;
      ConsumeStagedJsonEnvelope(payloadFile, base64Payload, out verifiedBase64);
      return verifiedBase64;
    }

    public static int RunStagedJson(string payloadFile) {
      string verifiedBase64;
      ParsedLauncherPayload parsed = ConsumeStagedJsonEnvelope(payloadFile, null, out verifiedBase64);
      return Run(parsed.Tier, parsed.Workspace, parsed.ReadOnly, parsed.Denied,
        parsed.Program, parsed.Command, parsed.Cwd, parsed.StateDirectory, parsed.ReadPaths);
    }

    static int RunBinary(byte[] raw) {
      ParsedLauncherPayload p = ParseBinaryPayload(raw);
      return Run(p.Tier, p.Workspace, p.ReadOnly, p.Denied, p.Program, p.Command, p.Cwd, p.StateDirectory, p.ReadPaths);
    }
    public static int Run(string base64Payload) {
      return RunBinary(Convert.FromBase64String(base64Payload));
    }
    public static int Main(string[] args) {
      try {
        ParsedLauncherPayload parsed;
        if (args.Length == 2 && args[0] == "--payload-file") {
          parsed = ConsumeStagedBinaryPayload(args[1]);
        } else if (args.Length == 1) {
          parsed = ParseBinaryPayload(Convert.FromBase64String(args[0]));
        } else {
          throw new ArgumentException("Expected --payload-file <path> or single base64 launcher payload");
        }
        return Run(parsed.Tier, parsed.Workspace, parsed.ReadOnly, parsed.Denied,
          parsed.Program, parsed.Command, parsed.Cwd, parsed.StateDirectory, parsed.ReadPaths);
      } catch (Exception e) {
        Console.Error.WriteLine("unitflow sandbox: " + e.Message);
        return 125;
      }
    }
  }
}
