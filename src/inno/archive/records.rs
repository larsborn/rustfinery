//! The records of the setup data for every version: `SetupHeader`, `SetupLanguage`, ...,
//! `TSetup` and `TData` of `refinery.lib.inno.archive`.

use super::codec;
use super::crypto::EncryptionHeader;
use super::reader::Reader;
use super::value::{EnumDef, Rec, V};
use super::version::InnoVersion;
use crate::error::{Error, Result};
use crate::inno_enum;

inno_enum!(pub CHECKSUM_TYPE = "CheckSumType", flag = false, [
    "Missing" = 0, "Adler32" = 1, "CRC32" = 2, "MD5" = 3, "SHA1" = 4, "SHA256" = 5,
]);

inno_enum!(pub FLAGS = "Flags", flag = true, [
    "Empty" = 0,
    "DisableStartupPrompt" = 1 << 0, "Uninstallable" = 1 << 1, "CreateAppDir" = 1 << 2,
    "DisableDirPage" = 1 << 3, "DisableDirExistsWarning" = 1 << 4, "DisableProgramGroupPage" = 1 << 5,
    "AllowNoIcons" = 1 << 6, "AlwaysRestart" = 1 << 7, "BackSolid" = 1 << 8,
    "AlwaysUsePersonalGroup" = 1 << 9, "WindowVisible" = 1 << 10, "WindowShowCaption" = 1 << 11,
    "WindowResizable" = 1 << 12, "WindowStartMaximized" = 1 << 13, "EnableDirDoesntExistWarning" = 1 << 14,
    "DisableAppendDir" = 1 << 15, "Password" = 1 << 16, "AllowRootDirectory" = 1 << 17,
    "DisableFinishedPage" = 1 << 18, "AdminPrivilegesRequired" = 1 << 19, "AlwaysCreateUninstallIcon" = 1 << 20,
    "OverwriteUninstRegEntries" = 1 << 21, "ChangesAssociations" = 1 << 22, "CreateUninstallRegKey" = 1 << 23,
    "UsePreviousAppDir" = 1 << 24, "BackColorHorizontal" = 1 << 25, "UsePreviousGroup" = 1 << 26,
    "UpdateUninstallLogAppName" = 1 << 27, "UsePreviousSetupType" = 1 << 28, "DisableReadyMemo" = 1 << 29,
    "AlwaysShowComponentsList" = 1 << 30, "FlatComponentsList" = 1 << 31, "ShowComponentSizes" = 1 << 32,
    "UsePreviousTasks" = 1 << 33, "DisableReadyPage" = 1 << 34, "AlwaysShowDirOnReadyPage" = 1 << 35,
    "AlwaysShowGroupOnReadyPage" = 1 << 36, "BzipUsed" = 1 << 37, "AllowUNCPath" = 1 << 38,
    "UserInfoPage" = 1 << 39, "UsePreviousUserInfo" = 1 << 40, "UninstallRestartComputer" = 1 << 41,
    "RestartIfNeededByRun" = 1 << 42, "ShowTasksTreeLines" = 1 << 43, "ShowLanguageDialog" = 1 << 44,
    "DetectLanguageUsingLocale" = 1 << 45, "AllowCancelDuringInstall" = 1 << 46, "WizardImageStretch" = 1 << 47,
    "AppendDefaultDirName" = 1 << 48, "AppendDefaultGroupName" = 1 << 49, "EncryptionUsed" = 1 << 50,
    "ChangesEnvironment" = 1 << 51, "ShowUndisplayableLanguages" = 1 << 52, "SetupLogging" = 1 << 53,
    "SignedUninstaller" = 1 << 54, "UsePreviousLanguage" = 1 << 55, "DisableWelcomePage" = 1 << 56,
    "CloseApplications" = 1 << 57, "RestartApplications" = 1 << 58, "AllowNetworkDrive" = 1 << 59,
    "ForceCloseApplications" = 1 << 60, "AppNameHasConsts" = 1 << 61, "UsePreviousPrivileges" = 1 << 62,
    "WizardResizable" = 1 << 63,
]);

// The flags of `Flags` beyond 64 bits; the reference has 69 of them.
inno_enum!(pub FLAGS_HIGH = "Flags", flag = true, [
    "UninstallLogging" = 1 << 0, "WizardModern" = 1 << 1, "WizardBorderStyled" = 1 << 2,
    "WizardKeepAspectRatio" = 1 << 3, "WizardLightButtonsUnstyled" = 1 << 4, "RedirectionGuard" = 1 << 5,
    "WizardBevelsHidden" = 1 << 6,
]);

inno_enum!(pub AUTO_BOOL = "AutoBool", flag = false, ["Auto" = 0, "No" = 1, "Yes" = 2]);
inno_enum!(pub WIZARD_STYLE = "WizardStyle", flag = false, ["Classic" = 0, "Modern" = 1]);
inno_enum!(pub WIZARD_DARK_STYLE = "WizardDarkStyle", flag = false, ["Light" = 0, "Dark" = 1, "Dynamic" = 2]);
inno_enum!(pub WIZARD_LIGHT_CONTROL_STYLING = "WizardLightControlStyling", flag = false, [
    "All" = 0, "AllButButtons" = 1, "OnlyRequired" = 2,
]);
inno_enum!(pub STORED_ALPHA_FORMAT = "StoredAlphaFormat", flag = false, [
    "AlphaIgnored" = 0, "AlphaDefined" = 1, "AlphaPremultiplied" = 2,
]);
inno_enum!(pub UNINSTALL_LOG_MODE = "UninstallLogMode", flag = false, ["Append" = 0, "New" = 1, "Overwrite" = 2]);
inno_enum!(pub SETUP_STYLE = "SetupStyle", flag = false, ["Classic" = 0, "Modern" = 1]);
inno_enum!(pub PRIVILEGES_REQUIRED = "PrivilegesRequired", flag = false, [
    "Nothing" = 0, "PowerUser" = 1, "Admin" = 2, "Lowest" = 3,
]);
inno_enum!(pub PRIVILEGES_REQUIRED_OVERRIDE_ALLOWED = "PrivilegesRequiredOverrideAllowed", flag = true, [
    "Empty" = 0, "CommandLine" = 1, "Dialog" = 2,
]);
inno_enum!(pub LANGUAGE_DETECTION = "LanguageDetection", flag = false, ["UI" = 0, "Locale" = 1, "Nothing" = 2]);
inno_enum!(pub COMPRESSION_METHOD = "CompressionMethod", flag = false, [
    "Store" = 0, "Flate" = 1, "BZip2" = 2, "LZMA1" = 3, "LZMA2" = 4,
]);
inno_enum!(pub ARCHITECTURE = "Architecture", flag = true, [
    "Unknown" = 1, "X86" = 2, "X64" = 4, "IA64" = 8, "ARM64" = 16,
]);
inno_enum!(pub SETUP_ENTRY_BITNESS = "SetupEntryBitness", flag = false, [
    "InstallDefault" = 0, "Bits32" = 1, "Bits64" = 2, "NativeBit" = 3, "CurrentProcessBit" = 4,
]);
inno_enum!(pub PASSWORD_TYPE = "PasswordType", flag = false, [
    "CRC32" = 0, "Nothing" = 0, "MD5" = 1, "SHA1" = 2, "XChaCha20" = 3,
]);
inno_enum!(pub SETUP_TYPE_ENUM = "SetupTypeEnum", flag = false, [
    "User" = 0, "DefaultFull" = 1, "DefaultCompact" = 2, "DefaultCustom" = 3,
]);
inno_enum!(pub SETUP_FLAGS = "SetupFlags", flag = true, [
    "Fixed" = 1, "Restart" = 2, "DisableNoUninstallWarning" = 4, "Exclusive" = 8, "DontInheritCheck" = 16,
]);
inno_enum!(pub STREAM_COMPRESSION_METHOD = "StreamCompressionMethod", flag = false, [
    "Store" = 0, "Flate" = 1, "LZMA1" = 2,
]);
inno_enum!(pub INSTALL_MODE = "InstallMode", flag = false, ["Normal" = 0, "Silent" = 1, "VerySilent" = 2]);
inno_enum!(pub SETUP_ENCRYPTION_SCOPE = "SetupEncryptionScope", flag = false, [
    "NoEncryption" = 0, "Files" = 1, "Full" = 2,
]);
inno_enum!(pub SETUP_TASK_FLAGS = "SetupTaskFlags", flag = true, [
    "Empty" = 0, "Exclusive" = 1, "Unchecked" = 2, "Restart" = 4, "CheckedOne" = 8, "DontInheritCheck" = 16,
]);
inno_enum!(pub SETUP_DIRECTORY_FLAGS = "SetupDirectoryFlags", flag = true, [
    "Empty" = 0, "NeverUninstall" = 1, "DeleteAfterInstall" = 2, "AlwaysUninstall" = 4,
    "SetNtfsCompression" = 8, "UnsetNtfsCompression" = 16,
]);
inno_enum!(pub SETUP_FILE_FLAGS = "SetupFileFlags", flag = true, [
    "Empty" = 0,
    "ConfirmOverwrite" = 1 << 0, "NeverUninstall" = 1 << 1, "RestartReplace" = 1 << 2,
    "DeleteAfterInstall" = 1 << 3, "RegisterServer" = 1 << 4, "RegisterTypeLib" = 1 << 5,
    "SharedFile" = 1 << 6, "IsReadmeFile" = 1 << 7, "CompareTimeStamp" = 1 << 8,
    "FontIsNotTrueType" = 1 << 9, "SkipIfSourceDoesntExist" = 1 << 10, "OverwriteReadOnly" = 1 << 11,
    "OverwriteSameVersion" = 1 << 12, "CustomDestName" = 1 << 13, "OnlyIfDestFileExists" = 1 << 14,
    "NoRegError" = 1 << 15, "UninsRestartDelete" = 1 << 16, "OnlyIfDoesntExist" = 1 << 17,
    "IgnoreVersion" = 1 << 18, "PromptIfOlder" = 1 << 19, "DontCopy" = 1 << 20,
    "UninsRemoveReadOnly" = 1 << 21, "RecurseSubDirsExternal" = 1 << 22, "ReplaceSameVersionIfContentsDiffer" = 1 << 23,
    "DontVerifyChecksum" = 1 << 24, "UninsNoSharedFilePrompt" = 1 << 25, "CreateAllSubDirs" = 1 << 26,
    "Bits32" = 1 << 27, "Bits64" = 1 << 28, "ExternalSizePreset" = 1 << 29,
    "SetNtfsCompression" = 1 << 30, "UnsetNtfsCompression" = 1 << 31, "GacInstall" = 1 << 32,
    "Download" = 1 << 33, "ExtractArchive" = 1 << 34,
]);
inno_enum!(pub SETUP_FILE_TYPE = "SetupFileType", flag = false, ["UserFile" = 0, "UninstExe" = 1, "RegSvrExe" = 2]);
inno_enum!(pub SETUP_FILE_COPY_MODE = "SetupFileCopyMode", flag = false, [
    "Normal" = 0, "IfDoesntExist" = 1, "AlwaysOverwrite" = 2, "AlwaysSkipIfSameOrOlder" = 3,
]);
inno_enum!(pub SETUP_FILE_VERIFICATION_TYPE = "SetupFileVerificationType", flag = false, [
    "Nothing" = 0, "Hash" = 1, "ISSig" = 2,
]);
inno_enum!(pub SETUP_ICON_CLOSE_SETTING = "SetupIconCloseSetting", flag = false, [
    "NoSetting" = 0, "CloseOnExit" = 1, "DontCloseOnExit" = 2,
]);
inno_enum!(pub SETUP_ICON_FLAGS = "SetupIconFlags", flag = true, [
    "Empty" = 0, "NeverUninstall" = 1, "RunMinimized" = 2, "CreateOnlyIfFileExists" = 4, "UseAppPaths" = 8,
    "FolderShortcut" = 16, "ExcludeFromShowInNewInstall" = 32, "PreventPinning" = 64,
    "HasAppUserModelToastActivatorCLSID" = 128,
]);
inno_enum!(pub SETUP_INI_FLAGS = "SetupIniFlags", flag = true, [
    "Empty" = 0, "CreateKeyIfDoesntExist" = 1, "UninsDeleteEntry" = 2, "UninsDeleteEntireSection" = 4,
    "UninsDeleteSectionIfEmpty" = 8, "HasValue" = 16,
]);
inno_enum!(pub SETUP_REGISTRY_TYPE = "SetupRegistryType", flag = false, [
    "Unset" = 0, "String" = 1, "ExpandString" = 2, "DWord" = 3, "Binary" = 4, "MultiString" = 5, "QWord" = 6,
]);
inno_enum!(pub SETUP_REGISTRY_FLAGS = "SetupRegistryFlags", flag = true, [
    "Empty" = 0, "CreateValueIfDoesntExist" = 1, "UninsDeleteValue" = 2, "UninsClearValue" = 4,
    "UninsDeleteEntireKey" = 8, "UninsDeleteEntireKeyIfEmpty" = 16, "PreserveStringType" = 32,
    "DeleteKey" = 64, "DeleteValue" = 128, "NoError" = 256, "DontCreateKey" = 512, "Bits32" = 1024,
    "Bits64" = 2048,
]);
inno_enum!(pub SETUP_DELETE_TYPE = "SetupDeleteType", flag = false, ["Files" = 0, "FilesAndSubdirs" = 1, "DirIfEmpty" = 2]);
inno_enum!(pub SETUP_RUN_WAIT = "SetupRunWait", flag = false, ["UntilTerminated" = 0, "NoWait" = 1, "UntilIdle" = 2]);
inno_enum!(pub SETUP_RUN_FLAGS = "SetupRunFlags", flag = true, [
    "Empty" = 0, "ShellExec" = 1, "SkipIfDoesntExist" = 2, "PostInstall" = 4, "Unchecked" = 8,
    "SkipIfSilent" = 16, "SkipIfNotSilent" = 32, "HideWizard" = 64, "Bits32" = 128, "Bits64" = 256,
    "RunAsOriginalUser" = 512, "DontLogParameters" = 1024, "LogOutput" = 2048,
]);
inno_enum!(pub SETUP_DATA_ENTRY_FLAGS = "SetupDataEntryFlags", flag = true, [
    "Empty" = 0, "VersionInfoValid" = 1, "VersionInfoNotValid" = 2, "BZipped" = 4, "TimeStampInUTC" = 8,
    "IsUninstallerExe" = 16, "CallInstructionOptimized" = 32, "ApplyTouchDateTime" = 64,
    "ChunkEncrypted" = 128, "ChunkCompressed" = 256, "SolidBreak" = 512, "Sign" = 1024, "SignOnce" = 2048,
]);
inno_enum!(pub SETUP_SIGN_MODE = "SetupSignMode", flag = false, ["NoSetting" = 0, "Yes" = 1, "Once" = 2, "Check" = 3]);

pub const EXTERNAL_LOCATION: u64 = 0xFFFF_FFFF;

/// The value of a flag of `Flags`, which has more than 64 members: the index of the member.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeaderFlag(pub u32);

/// `Flags`: a set of up to 128 header flags.
pub fn header_flag(name: &str) -> HeaderFlag {
    if let Some(k) = FLAGS.members.iter().skip(1).position(|(n, _)| *n == name) {
        return HeaderFlag(k as u32);
    }
    if let Some(k) = FLAGS_HIGH.members.iter().position(|(n, _)| *n == name) {
        return HeaderFlag(64 + k as u32);
    }
    panic!("unknown header flag {}", name)
}

/// The names of the header flags that are set, in definition order.
pub fn header_flag_names(value: u128) -> Vec<&'static str> {
    let mut names = Vec::new();
    for (k, (n, _)) in FLAGS.members.iter().skip(1).enumerate() {
        if value >> k & 1 == 1 {
            names.push(*n);
        }
    }
    for (k, (n, _)) in FLAGS_HIGH.members.iter().enumerate() {
        if value >> (64 + k) & 1 == 1 {
            names.push(*n);
        }
    }
    names
}

/// The context of an `InnoStruct`: the version and the codec of its strings.
#[derive(Clone)]
pub struct Ctx {
    pub version: InnoVersion,
    pub codec: String,
}

impl Ctx {
    pub fn new(version: InnoVersion, codec: &str) -> Ctx {
        Ctx { version, codec: codec.to_string() }
    }

    /// `InnoStruct._decode`.
    pub fn decode(&self, data: &[u8]) -> String {
        if self.version.unicode() {
            codec::decode_replace(data, "utf-16le").unwrap_or_default()
        } else {
            match codec::decode(data, &self.codec) {
                Ok(s) => s,
                Err(_) => codec::decode(data, "latin1").unwrap_or_default(),
            }
        }
    }

    /// `InnoStruct._read_string`.
    pub fn read_string(&self, reader: &mut Reader) -> Result<String> {
        if self.version.unicode() {
            let data = reader.read_length_prefixed()?;
            Ok(codec::decode(data, "utf-16le")?)
        } else {
            let data = reader.read_length_prefixed()?;
            Ok(self.decode(data))
        }
    }
}

fn s(value: String) -> V {
    V::Str(value)
}

fn b(value: &[u8]) -> V {
    V::Bytes(value.to_vec())
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|b| *b as char).collect()
}

/// `reader.read_length_prefixed_ascii()`: Latin-1.
fn read_ascii(reader: &mut Reader) -> Result<String> {
    Ok(latin1(reader.read_length_prefixed()?))
}

fn u(value: u64) -> V {
    V::Int(value as i128)
}

// ---------------------------------------------------------------------------------------------
// versions of Windows

pub fn version_rec(reader: &mut Reader, v: &InnoVersion) -> Result<V> {
    let build = if v.ge(1, 3, 19) { reader.u16()? } else { 0 };
    let minor = reader.u8()?;
    let major = reader.u8()?;
    Ok(V::Ver { major, minor, build })
}

pub fn windows_version(reader: &mut Reader, v: &InnoVersion) -> Result<V> {
    let mut r = Rec::new();
    r.set("OS", version_rec(reader, v)?);
    r.set("NT", version_rec(reader, v)?);
    if v.ge(1, 3, 19) {
        let minor = reader.read_exactly(2)?;
        r.set("ServicePackMinor", u(minor[0] as u64));
        r.set("ServicePackMajor", u(minor[1] as u64));
    } else {
        r.set("ServicePackMinor", u(0));
        r.set("ServicePackMajor", u(0));
    }
    Ok(V::Rec(r))
}

pub fn win_ver_range(reader: &mut Reader, v: &InnoVersion) -> Result<V> {
    let mut r = Rec::new();
    r.set("Min", windows_version(reader, v)?);
    r.set("Max", windows_version(reader, v)?);
    Ok(V::Rec(r))
}

// ---------------------------------------------------------------------------------------------
// the setup header

/// `SetupHeader`, with the raw strings that `TSetup` decodes later and the private attributes.
pub struct SetupHeader {
    pub rec: Rec,
    /// The flags, which have more than 64 members.
    pub flags: u128,
    pub license: Option<String>,
    pub compiled_code: Option<Vec<u8>>,
    /// `Encryption`: the header of the encryption.
    pub encryption: EncryptionHeader,
}

const HEADER_RECODED: &[&str] = &[
    "AppComment", "AppContact", "AppCopyright", "AppId", "AppModifyPath", "AppMutex", "AppName",
    "AppPublisher", "AppPublisherUrl", "AppReadmeFile", "AppSupportPhone", "AppSupportUrl",
    "AppUpdatesUrl", "AppVersion", "AppVersionedName", "BaseFilename", "ChangesAssociations",
    "ChangesEnvironment", "CloseApplicationsFilter", "CreateUninstallRegistryKey", "DefaultDirName",
    "DefaultGroupName", "DefaultOrganisation", "DefaultSerial", "DefaultUsername", "SetupMutex",
    "Uninstallable", "UninstallFilesDir", "UninstallIcon", "UninstallName",
];

impl SetupHeader {
    pub fn parse(reader: &mut Reader, v: &InnoVersion, header_encryption: Option<&EncryptionHeader>) -> Result<SetupHeader> {
        let ctx = Ctx::new(*v, "latin1");
        let mut r = Rec::new();
        let mut license: Option<String> = None;
        let mut compiled: Option<Vec<u8>> = None;
        let rs = |reader: &mut Reader| -> Result<V> { Ok(b(reader.read_length_prefixed()?)) };

        if v.lt(1, 3, 0) {
            reader.u32()?;
        }
        for name in [
            "AppId", "AppPublisher", "AppPublisherUrl", "AppSupportPhone", "AppSupportUrl", "AppUpdatesUrl",
            "AppVersion", "UninstallFilesDir", "UninstallName", "UninstallIcon", "AppMutex", "DefaultUsername",
            "DefaultOrganisation", "DefaultSerial", "AppReadmeFile", "AppContact", "AppComment", "AppModifyPath",
            "SetupMutex",
        ] {
            r.set(name, V::None);
        }
        r.set("AppName", rs(reader)?);
        r.set("AppVersionedName", rs(reader)?);
        if v.ge(1, 3, 0) {
            r.set("AppId", rs(reader)?);
        }
        r.set("AppCopyright", rs(reader)?);
        if v.ge(1, 3, 0) {
            r.set("AppPublisher", rs(reader)?);
            r.set("AppPublisherUrl", rs(reader)?);
        }
        if v.ge(5, 1, 13) {
            r.set("AppSupportPhone", rs(reader)?);
        }
        if v.ge(1, 3, 0) {
            r.set("AppSupportUrl", rs(reader)?);
            r.set("AppUpdatesUrl", rs(reader)?);
            r.set("AppVersion", rs(reader)?);
        }
        r.set("DefaultDirName", rs(reader)?);
        r.set("DefaultGroupName", rs(reader)?);
        if v.lt(3, 0, 0) {
            let data = reader.read_length_prefixed()?;
            r.set("UninstallIconName", s(codec::decode(data, "cp1252")?));
        }
        r.set("BaseFilename", rs(reader)?);
        if v.ge(1, 3, 0) && v.lt(5, 2, 5) {
            license = Some(read_ascii(reader)?);
            r.set("InfoHead", s(read_ascii(reader)?));
            r.set("InfoTail", s(read_ascii(reader)?));
        }
        if v.ge(1, 3, 3) {
            r.set("UninstallFilesDir", rs(reader)?);
        }
        if v.ge(1, 3, 6) {
            r.set("UninstallName", rs(reader)?);
            r.set("UninstallIcon", rs(reader)?);
        }
        if v.ge(1, 3, 14) {
            r.set("AppMutex", rs(reader)?);
        }
        if v.ge(3, 0, 0) {
            r.set("DefaultUsername", rs(reader)?);
            r.set("DefaultOrganisation", rs(reader)?);
        }
        if v.ge(4, 0, 0) || v.isx() && v.ge4(3, 0, 6, 1) {
            r.set("DefaultSerial", rs(reader)?);
        }
        if (v.ge(4, 0, 0) && v.lt(5, 2, 5)) || v.isx() && v.ge(1, 3, 24) {
            compiled = Some(reader.read_length_prefixed()?.to_vec());
        }
        if v.ge(4, 2, 4) {
            r.set("AppReadmeFile", rs(reader)?);
            r.set("AppContact", rs(reader)?);
            r.set("AppComment", rs(reader)?);
            r.set("AppModifyPath", rs(reader)?);
        }
        let value = if v.ge(5, 3, 8) { rs(reader)? } else { V::None };
        r.set("CreateUninstallRegistryKey", value);
        let value = if v.ge(5, 3, 10) { rs(reader)? } else { V::None };
        r.set("Uninstallable", value);
        if v.ge(5, 5, 0) {
            r.set("CloseApplicationsFilter", rs(reader)?);
        }
        if v.ge(5, 5, 6) {
            r.set("SetupMutex", rs(reader)?);
        }
        if v.ge(5, 6, 1) {
            r.set("ChangesEnvironment", rs(reader)?);
            r.set("ChangesAssociations", rs(reader)?);
        } else {
            r.set("ChangesEnvironment", V::None);
            r.set("ChangesAssociations", V::None);
        }
        if v.ge(6, 3, 0) {
            r.set("ArchitecturesAllowed", s(ctx.read_string(reader)?));
            r.set("ArchitecturesInstallIn64BitMode", s(ctx.read_string(reader)?));
        }
        if v.ge(6, 4, 2) {
            r.set("CloseApplicationsFilterExcludes", rs(reader)?);
        }
        if v.ge(6, 5, 0) {
            r.set("SevenZipLibraryName", rs(reader)?);
        } else {
            r.set("SevenZipLibraryName", V::None);
        }
        if v.ge(6, 7, 0) {
            r.set("UsePreviousAppDir", rs(reader)?);
            r.set("UsePreviousGroup", rs(reader)?);
            r.set("UsePreviousSetupType", rs(reader)?);
            r.set("UsePreviousTasks", rs(reader)?);
            r.set("UsePreviousUserInfo", rs(reader)?);
        }
        if v.ge(5, 2, 5) {
            license = Some(read_ascii(reader)?);
            r.set("InfoHead", s(read_ascii(reader)?));
            r.set("InfoTail", s(read_ascii(reader)?));
        }
        if v.ge(5, 2, 1) && v.lt(5, 3, 10) {
            r.set("UninstallerSignature", rs(reader)?);
        }
        if v.ge(5, 2, 5) {
            compiled = Some(reader.read_length_prefixed()?.to_vec());
        }
        if let Some(code) = &compiled {
            if !code.is_empty() && !code.starts_with(b"IFPS") && &code[..code.len().min(4)] != b"IFPS" {
                return Err(Error::Value("Invalid signature in compiled code.".into()));
            }
        }
        if v.ge(2, 0, 6) && v.ascii() {
            r.set("Charset", b(reader.read(0x20)));
        } else {
            r.set("Charset", u(0));
        }
        let count = if v.ge(4, 0, 0) {
            reader.u32()?
        } else if v.ge(2, 0, 1) {
            1
        } else {
            0
        };
        r.set("LanguageCount", u(count));
        r.set("MessageCount", u(if v.ge(4, 2, 1) { reader.u32()? } else { 0 }));
        r.set("PermissionCount", u(if v.ge(4, 1, 0) { reader.u32()? } else { 0 }));
        if v.ge(2, 0, 0) || v.isx() {
            r.set("TypeCount", u(reader.u32()?));
            r.set("ComponentCount", u(reader.u32()?));
        } else {
            r.set("TypeCount", u(0));
            r.set("ComponentCount", u(0));
        }
        let tasks = if v.ge(2, 0, 0) || v.isx() && v.ge(1, 3, 17) { reader.u32()? } else { 0 };
        r.set("TaskCount", u(tasks));
        r.set("DirectoryCount", u(reader.u32()?));
        r.set("ISSigCount", u(if v.ge(6, 5, 0) { reader.u32()? } else { 0 }));
        for name in [
            "FileCount", "DataEntryCount", "IconCount", "IniEntryCount", "RegistryCount", "DeleteCount",
            "UninstallDeleteCount", "RunCount", "UninstallRunCount",
        ] {
            r.set(name, u(reader.u32()?));
        }
        let (license_len, _infhead_len, _inftail_len) = if v.lt(1, 3, 0) {
            (reader.u32()?, reader.u32()?, reader.u32()?)
        } else {
            (0, 0, 0)
        };
        r.set("CompiledCodeVersion", u(if v.ge4(7, 0, 0, 3) { reader.u32()? } else { 0 }));
        r.set("WindowsVersion", win_ver_range(reader, v)?);
        r.set("BackColor1", u(if v.lt4(6, 4, 0, 1) { reader.u32()? } else { 0 }));
        r.set("BackColor2", u(if v.ge(1, 3, 3) && v.lt4(6, 4, 0, 1) { reader.u32()? } else { 0 }));
        if v.lt(5, 5, 7) {
            r.set("LargeImageBackColor", u(reader.u32()?));
        }
        if (v.ge(2, 0, 0) && v.lt(5, 0, 4)) || v.isx() {
            r.set("SmallImageBackColor", u(reader.u32()?));
        }
        if v.ge(6, 0, 0) {
            if v.lt(6, 6, 0) {
                r.set("WizardStyle", WIZARD_STYLE.make(reader.u8()? as i64)?);
            } else {
                r.set("WizardStyle", V::None);
            }
            r.set("WizardResizePercentX", u(reader.u32()?));
            r.set("WizardResizePercentY", u(reader.u32()?));
        } else {
            r.set("WizardStyle", WIZARD_STYLE.of("Classic"));
            r.set("WizardResizePercentX", u(0));
            r.set("WizardResizePercentY", u(0));
        }
        if v.ge(6, 6, 0) {
            r.set("WizardDarkStyle", WIZARD_DARK_STYLE.make(reader.u8()? as i64)?);
        } else {
            r.set("WizardDarkStyle", V::None);
        }
        if v.ge(5, 5, 7) {
            r.set("StoredAlphaFormat", STORED_ALPHA_FORMAT.make(reader.u8()? as i64)?);
        } else {
            r.set("StoredAlphaFormat", STORED_ALPHA_FORMAT.of("AlphaIgnored"));
        }
        if v.ge(6, 5, 2) {
            r.set("LargeImageBackColor", u(reader.u32()?));
            r.set("SmallImageBackColor", u(reader.u32()?));
        }
        if v.ge(6, 7, 0) {
            r.set("WizardBackColor", u(reader.u32()?));
        }
        if v.ge(6, 6, 0) {
            r.set("LargeImageBackColorDynamicDark", u(reader.u32()?));
            r.set("SmallImageBackColorDynamicDark", u(reader.u32()?));
        } else {
            r.set("LargeImageBackColorDynamicDark", V::None);
            r.set("SmallImageBackColorDynamicDark", V::None);
        }
        if v.ge(6, 7, 0) {
            r.set("WizardBackColorDynamicDark", u(reader.u32()?));
        }
        r.set("WizardImageOpacity", u(if v.ge(6, 6, 1) { reader.u8()? } else { 0 }));
        if v.ge(6, 7, 0) {
            r.set("WizardBackImageOpacity", u(reader.u8()?));
            r.set("WizardLightControlStyling", WIZARD_LIGHT_CONTROL_STYLING.make(reader.u8()? as i64)?);
        }
        let encryption = if v.ge(6, 5, 0) {
            header_encryption.ok_or_else(|| Error::Value("AssertionError".into()))?.clone()
        } else if v.ge(6, 4, 0) {
            EncryptionHeader::parse_v2(reader)?
        } else {
            EncryptionHeader::parse_v1(reader, v)?
        };
        r.set("Encryption", encryption.to_value());
        if v.ge(4, 0, 0) {
            r.set("ExtraDiskSpace", V::Int(reader.i64()? as i128));
            r.set("SlicesPerDisk", u(reader.u32()?));
        } else {
            r.set("ExtraDiskSpace", u(reader.u32()?));
            r.set("SlicesPerDisk", u(1));
        }
        if v.ge(2, 0, 0) && v.lt(5, 0, 0) {
            r.set("InstallMode", INSTALL_MODE.make_or(reader.u8()? as i64, "Normal"));
        } else {
            r.set("InstallMode", INSTALL_MODE.of("Normal"));
        }
        if v.ge(1, 3, 0) {
            r.set("UninstallLogMode", UNINSTALL_LOG_MODE.make(reader.u8()? as i64)?);
        } else {
            r.set("UninstallLogMode", UNINSTALL_LOG_MODE.of("New"));
        }
        if v.ge(5, 0, 0) {
            r.set("SetupStyle", SETUP_STYLE.of("Modern"));
        } else if v.ge(2, 0, 0) || v.isx() && v.ge(1, 3, 13) {
            r.set("SetupStyle", SETUP_STYLE.make(reader.u8()? as i64)?);
        } else {
            r.set("SetupStyle", SETUP_STYLE.of("Classic"));
        }
        if v.ge(1, 3, 6) {
            r.set("DirExistsWarning", AUTO_BOOL.make(reader.u8()? as i64)?);
        } else {
            r.set("DirExistsWarning", AUTO_BOOL.of("Auto"));
        }
        if v.isx() && v.ge(2, 0, 10) && v.lt(3, 0, 0) {
            r.set("CodeLineOffset", u(reader.u32()?));
        }
        let mut flags: u128 = 0;
        let bit = |name: &str| 1u128 << header_flag(name).0;
        r.set("Flags", V::Int(0));
        if v.ge(3, 0, 0) && v.lt(3, 0, 3) {
            let val = AUTO_BOOL.make(reader.u8()? as i64)?.as_int();
            if val == 0 {
                flags |= bit("RestartIfNeededByRun");
            } else if val == 2 {
                flags |= bit("AlwaysRestart");
            }
        }
        if v.ge(3, 0, 4) || v.isx() && v.ge(3, 0, 3) {
            r.set("PrivilegesRequired", PRIVILEGES_REQUIRED.make(reader.u8()? as i64)?);
        }
        if v.ge(5, 7, 0) {
            r.set("PrivilegesRequiredOverrideAllowed", PRIVILEGES_REQUIRED_OVERRIDE_ALLOWED.make(reader.u8()? as i64)?);
        }
        if v.ge(4, 0, 10) {
            r.set("ShowLanguageDialog", AUTO_BOOL.make(reader.u8()? as i64)?);
            r.set("LanguageDetection", LANGUAGE_DETECTION.make(reader.u8()? as i64)?);
        }
        if v.ge(4, 1, 5) {
            let raw = reader.u8()? as i64;
            COMPRESSION_METHOD.make(raw)?;
            let method = if v.lt(4, 2, 5) || v.lt(4, 2, 6) {
                // The reference applies the conversion for versions before 4.2.5 also to 4.2.5
                // (bugs/inno.md).
                if raw > 2 {
                    return Err(Error::Value(format!(
                        "Compression method {} cannot be represented before version 4.2.5.",
                        raw
                    )));
                }
                COMPRESSION_METHOD.make(raw + 1)?
            } else if v.lt(5, 3, 9) {
                if raw > 3 {
                    return Err(Error::Value(format!(
                        "Compression method {} cannot be represented before version 5.3.9.",
                        raw
                    )));
                }
                COMPRESSION_METHOD.make(raw)?
            } else {
                COMPRESSION_METHOD.make(raw)?
            };
            r.set("CompressionMethod", method);
        }
        if v.ge(5, 1, 0) && v.lt(6, 3, 0) {
            r.set("ArchitecturesAllowed", ARCHITECTURE.make(reader.u8()? as i64)?);
            r.set("ArchitecturesInstallIn64BitMode", ARCHITECTURE.make(reader.u8()? as i64)?);
        } else if v.lt(5, 1, 0) {
            r.set("ArchitecturesAllowed", ARCHITECTURE.make(0)?);
            r.set("ArchitecturesInstallIn64BitMode", ARCHITECTURE.make(0)?);
        }
        if v.ge(5, 2, 1) && v.lt(5, 3, 10) {
            r.set("UninstallerOriginalSize", u(reader.u32()?));
            r.set("UninstallheaderCrc", u(reader.u32()?));
        }
        if v.ge(5, 3, 3) {
            r.set("DisableDirPage", AUTO_BOOL.make(reader.u8()? as i64)?);
            r.set("DisableProgramGroupPage", AUTO_BOOL.make(reader.u8()? as i64)?);
        }
        if v.ge(5, 5, 0) {
            r.set("UninstallDisplaySize", u(reader.u64()?));
        } else if v.ge(5, 3, 6) {
            r.set("UninstallDisplaySize", u(reader.u32()?));
        } else {
            r.set("UninstallDisplaySize", u(0));
        }

        let mut list: Vec<&str> = Vec::new();
        list.push("DisableStartupPrompt");
        if v.lt(5, 3, 10) {
            list.push("Uninstallable");
        }
        list.push("CreateAppDir");
        if v.lt(5, 3, 3) {
            list.push("DisableDirPage");
        }
        if v.lt(1, 3, 6) {
            list.push("DisableDirExistsWarning");
        }
        if v.lt(5, 3, 3) {
            list.push("DisableProgramGroupPage");
        }
        list.push("AllowNoIcons");
        if v.lt(3, 0, 0) || v.ge(3, 0, 3) {
            list.push("AlwaysRestart");
        }
        if v.lt(1, 3, 3) {
            list.push("BackSolid");
        }
        list.push("AlwaysUsePersonalGroup");
        if v.lt(6, 4, 0) {
            list.extend(["WindowVisible", "WindowShowCaption", "WindowResizable", "WindowStartMaximized"]);
        }
        list.push("EnableDirDoesntExistWarning");
        if v.lt(4, 1, 2) {
            list.push("DisableAppendDir");
        }
        list.extend(["Password", "AllowRootDirectory", "DisableFinishedPage"]);
        if v.bits() > 16 {
            if v.lt(3, 0, 4) {
                list.push("AdminPrivilegesRequired");
            }
            if v.lt(3, 0, 0) {
                list.push("AlwaysCreateUninstallIcon");
            }
            if v.lt(1, 3, 6) {
                list.push("OverwriteUninstRegEntries");
            }
            if v.lt(5, 6, 1) {
                list.push("ChangesAssociations");
            }
        }
        if v.lt(5, 3, 8) {
            list.push("CreateUninstallRegKey");
        }
        if v.lt(6, 7, 0) {
            list.push("UsePreviousAppDir");
        }
        if v.lt(6, 4, 0) {
            list.push("BackColorHorizontal");
        }
        if v.lt(6, 7, 0) {
            list.push("UsePreviousGroup");
        }
        list.push("UpdateUninstallLogAppName");
        if v.lt(6, 7, 0) {
            list.push("UsePreviousSetupType");
        }
        list.extend(["DisableReadyMemo", "AlwaysShowComponentsList", "FlatComponentsList", "ShowComponentSizes"]);
        if v.lt(6, 7, 0) {
            list.push("UsePreviousTasks");
        }
        list.extend(["DisableReadyPage", "AlwaysShowDirOnReadyPage", "AlwaysShowGroupOnReadyPage"]);
        if v.lt(4, 1, 5) {
            list.push("BzipUsed");
        }
        list.extend(["AllowUNCPath", "UserInfoPage"]);
        if v.lt(6, 7, 0) {
            list.push("UsePreviousUserInfo");
        }
        list.extend(["UninstallRestartComputer", "RestartIfNeededByRun", "ShowTasksTreeLines"]);
        if v.lt(4, 0, 10) {
            list.push("ShowLanguageDialog");
        }
        if v.ge(4, 0, 1) && v.lt(4, 0, 10) {
            list.push("DetectLanguageUsingLocale");
        }
        if v.ge(4, 0, 9) {
            list.push("AllowCancelDuringInstall");
        }
        if v.ge(4, 1, 3) {
            list.push("WizardImageStretch");
        }
        if v.ge(4, 1, 8) {
            list.extend(["AppendDefaultDirName", "AppendDefaultGroupName"]);
        }
        if v.lt(6, 5, 0) && v.ge(4, 2, 2) {
            list.push("EncryptionUsed");
        }
        if v.ge(5, 0, 4) && v.lt(5, 6, 1) {
            list.push("ChangesEnvironment");
        }
        if v.ge(5, 1, 7) && v.ascii() {
            list.push("ShowUndisplayableLanguages");
        }
        if v.ge(5, 1, 13) {
            list.push("SetupLogging");
        }
        if v.ge(5, 2, 1) {
            list.push("SignedUninstaller");
        }
        if v.ge(5, 3, 8) {
            list.push("UsePreviousLanguage");
        }
        if v.ge(5, 3, 9) {
            list.push("DisableWelcomePage");
        }
        if v.ge(5, 5, 0) {
            list.extend(["CloseApplications", "RestartApplications", "AllowNetworkDrive"]);
        }
        if v.ge(5, 5, 7) {
            list.push("ForceCloseApplications");
        }
        if v.ge(6, 0, 0) {
            list.extend(["AppNameHasConsts", "UsePreviousPrivileges", "WizardResizable"]);
        }
        if v.ge(6, 3, 0) {
            list.push("UninstallLogging");
        }
        if v.ge(6, 6, 0) {
            list.extend(["WizardModern", "WizardBorderStyled", "WizardKeepAspectRatio"]);
            if v.lt(6, 7, 0) {
                list.push("WizardLightButtonsUnstyled");
            }
        }
        if v.ge(6, 7, 0) {
            list.extend(["RedirectionGuard", "WizardBevelsHidden"]);
        }

        let flagsize;
        if v.ge(6, 7, 0) {
            let flag_offset = reader.tell();
            for name in &list {
                if reader.read_bit()? {
                    flags |= bit(name);
                }
            }
            reader.byte_align();
            reader.seekset((flag_offset + 8) as i64);
            flagsize = 0;
        } else {
            flagsize = list.len().div_ceil(8);
            let check = reader.peek(flagsize + 1 + 4 + 1);
            if check.is_empty() {
                return Err(Error::Index("index out of range".into()));
            }
            if check[0] == 0 {
                let n = check.len();
                let last = check[n - 1];
                // bytecheck[~3:~0]
                let lo = n.saturating_sub(4);
                let hi = n - 1;
                let window = if lo < hi { &check[lo..hi] } else { &check[0..0] };
                if last != 0 || window == b"\0\0\0" {
                    reader.u8()?;
                }
            }
            for name in &list {
                if reader.read_bit()? {
                    flags |= bit(name);
                }
            }
        }
        let has = |flags: u128, name: &str| flags & bit(name) != 0;
        if v.lt(3, 0, 4) {
            let value = if has(flags, "AdminPrivilegesRequired") { "Admin" } else { "Nothing" };
            r.set("PrivilegesRequired", PRIVILEGES_REQUIRED.of(value));
        }
        if v.lt(4, 0, 10) {
            r.set("ShowLanguageDialog", AUTO_BOOL.of(if has(flags, "ShowLanguageDialog") { "Yes" } else { "No" }));
            let value = if has(flags, "DetectLanguageUsingLocale") { "Locale" } else { "UI" };
            r.set("LanguageDetection", LANGUAGE_DETECTION.of(value));
        }
        if v.lt(4, 1, 5) {
            let value = if has(flags, "BzipUsed") { "BZip2" } else { "Flate" };
            r.set("CompressionMethod", COMPRESSION_METHOD.of(value));
        }
        if v.lt(5, 3, 3) {
            r.set("DisableDirPage", AUTO_BOOL.of(if has(flags, "DisableDirPage") { "Yes" } else { "No" }));
            let value = if has(flags, "DisableProgramGroupPage") { "Yes" } else { "No" };
            r.set("DisableProgramGroupPage", AUTO_BOOL.of(value));
        }
        if v.lt(1, 3, 0) {
            // The reference reads the length of the license for all three texts.
            let mut text = || latin1_cp1252(reader.read(license_len as usize));
            license = Some(text()?);
            r.set("InfoHead", s(text()?));
            r.set("InfoTail", s(text()?));
        }
        if v.lt(6, 7, 0) {
            reader.byte_align();
            if flagsize == 3 {
                reader.u8()?;
            }
        }
        if compiled.is_none() {
            // The reference reads `self._CompiledCode`, which versions before 4.0.0 never set
            // (bugs/inno.md).
            return Err(Error::Value("'SetupHeader' object has no attribute '_CompiledCode'".into()));
        }
        Ok(SetupHeader { rec: r, flags, license, compiled_code: compiled, encryption })
    }

    pub fn has_flag(&self, name: &str) -> bool {
        self.flags & (1u128 << header_flag(name).0) != 0
    }

    /// `recode_strings`.
    pub fn recode_strings(&mut self, codec_name: &str) -> Result<()> {
        for name in HEADER_RECODED {
            let Some(value) = self.rec.get_mut(name) else { continue };
            match value {
                V::None => continue,
                V::Bytes(data) => {
                    let text = codec::decode(data, codec_name)?;
                    *value = V::Str(text);
                }
                _ => return Err(Error::Value(format!("Attempting to decode {} which was already decoded.", name))),
            }
        }
        Ok(())
    }

    /// The record with the flags written as the reference writes them.
    pub fn to_value(&self) -> V {
        let mut rec = self.rec.clone();
        rec.set("Flags", V::Str(String::new()));
        V::Rec(rec)
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        self.rec.str(name)
    }

    pub fn int(&self, name: &str) -> i128 {
        self.rec.int(name)
    }
}

fn latin1_cp1252(data: &[u8]) -> Result<String> {
    Ok(codec::decode(data, "cp1252")?)
}

// ---------------------------------------------------------------------------------------------
// languages and messages

pub struct SetupLanguage {
    pub rec: Rec,
    pub compiled_messages: Vec<u8>,
    pub codepage: String,
}

impl SetupLanguage {
    pub fn parse(reader: &mut Reader, v: &InnoVersion) -> Result<SetupLanguage> {
        let ctx = Ctx::new(*v, "latin1");
        let mut r = Rec::new();
        r.set("Name", s(ctx.read_string(reader)?));
        let language_name = reader.read_length_prefixed()?.to_vec();
        r.set("DialogFont", s(ctx.read_string(reader)?));
        let value = if v.lt(6, 6, 0) { s(ctx.read_string(reader)?) } else { V::None };
        r.set("TitleFont", value);
        r.set("WelcomeFont", s(ctx.read_string(reader)?));
        let value = if v.lt(6, 6, 0) { s(ctx.read_string(reader)?) } else { V::None };
        r.set("CopyrightFont", value);
        let compiled_messages = reader.read_length_prefixed()?.to_vec();
        if v.ge(4, 0, 1) {
            r.set("LicenseText", s(read_ascii(reader)?));
            r.set("InfoBefore", s(read_ascii(reader)?));
            r.set("InfoAfter", s(read_ascii(reader)?));
        } else {
            r.set("LicenseText", s(String::new()));
            r.set("InfoBefore", s(String::new()));
            r.set("InfoAfter", s(String::new()));
        }
        let mut lid = Rec::new();
        let value = if v.lt(6, 6, 0) { reader.i32()? } else { reader.u16()? as i64 };
        lid.set("Value", V::Int(value as i128));
        let name = u32::try_from(value).ok().and_then(crate::units::formats::archive::chm::lcid::language_name);
        lid.set("Name", V::opt_str(name.map(String::from)));
        r.set("LanguageId", V::Rec(lid));
        let codepage = if v.lt(4, 2, 2) {
            u32::try_from(value)
                .ok()
                .and_then(crate::units::formats::archive::chm::lcid::default_codepage)
                .unwrap_or("cp1252")
                .to_string()
        } else if v.ascii() {
            let cp = reader.u32()?;
            format!("cp{}", if cp == 0 { 1252 } else { cp })
        } else {
            if v.lt(5, 3, 0) {
                reader.u32()?;
            }
            "utf-16le".to_string()
        };
        r.set("Codepage", s(codepage.clone()));
        let decoded = if v.ge(4, 2, 2) {
            codec::decode(&language_name, "utf-16le")?
        } else {
            codec::decode(&language_name, &codepage)?
        };
        r.set("LanguageName", s(decoded));
        r.set("DialogFontSize", u(reader.u32()?));
        if v.lt(4, 1, 0) {
            r.set("DialogFontStandardHeight", u(reader.u32()?));
        }
        if v.lt(6, 6, 0) {
            r.set("TitleFontSize", u(reader.u32()?));
            r.set("DialogFontBaseScaleHeight", V::None);
            r.set("DialogFontBaseScaleWidth", V::None);
        } else {
            r.set("TitleFontSize", V::None);
            r.set("DialogFontBaseScaleHeight", u(reader.u32()?));
            r.set("DialogFontBaseScaleWidth", u(reader.u32()?));
        }
        r.set("WelcomeFontSize", u(reader.u32()?));
        if v.lt(6, 6, 0) {
            r.set("CopyrightFontSize", u(reader.u32()?));
        } else {
            r.set("CopyrightFontSize", V::None);
        }
        if v.ge(5, 2, 3) {
            r.set("RightToLeft", u(reader.u8()?));
        }
        Ok(SetupLanguage { rec: r, compiled_messages, codepage })
    }
}

/// `_MESSAGE_LISTS`.
pub static MESSAGE_LISTS: &[((u32, u32, u32), usize, (u32, u32, u32), Option<(u32, u32, u32)>, [usize; 12])] = &[
    ((5, 1, 11), 207, (5, 1, 11), Some((5, 5, 0)), [10, 16, 83, 27, 35, 124, 125, 126, 127, 128, 129, 54]),
    ((5, 5, 0), 220, (5, 5, 0), Some((5, 5, 3)), [12, 18, 89, 32, 40, 131, 132, 133, 134, 135, 136, 60]),
    ((5, 5, 3), 221, (5, 5, 3), Some((6, 0, 0)), [12, 18, 90, 32, 40, 132, 133, 134, 135, 136, 137, 61]),
    ((6, 0, 0), 240, (6, 0, 0), Some((6, 0, 3)), [16, 22, 95, 36, 44, 145, 146, 147, 148, 149, 150, 64]),
    ((6, 0, 0), 243, (6, 0, 3), Some((6, 1, 0)), [16, 22, 97, 36, 45, 148, 149, 150, 151, 152, 153, 66]),
    ((6, 0, 0), 261, (6, 1, 0), Some((6, 4, 0)), [16, 22, 114, 37, 46, 165, 166, 167, 168, 169, 170, 74]),
    ((6, 4, 0), 266, (6, 4, 0), Some((6, 5, 0)), [16, 22, 118, 38, 47, 169, 170, 171, 172, 173, 174, 77]),
    ((6, 5, 0), 281, (6, 5, 0), None, [19, 25, 121, 41, 50, 172, 173, 174, 175, 176, 177, 80]),
];

/// `SetupMessageName`, in the order of the enumeration.
pub static SETUP_MESSAGE_NAMES: &[&str] = &[
    "ButtonBack", "ButtonNext", "FullInstallation", "CompactInstallation", "CustomInstallation",
    "ReadyMemoComponents", "ReadyMemoDir", "ReadyMemoGroup", "ReadyMemoTasks", "ReadyMemoType",
    "ReadyMemoUserInfo", "ErrorInternal2",
];

/// `SetupMessages`: the compiled messages of one language.
#[derive(Clone)]
pub struct SetupMessages {
    pub identifier: String,
    pub version: (u32, u32, u32),
    pub texts: Vec<String>,
    /// The index into `MESSAGE_LISTS`.
    pub list: Option<usize>,
}

impl SetupMessages {
    pub fn parse(data: &[u8], unicode: bool, codec_name: &str) -> std::result::Result<SetupMessages, String> {
        if data.len() <= 80 {
            return Err("The messages are cut short.".into());
        }
        let head = &data[..64];
        let end = head.iter().position(|b| *b == 0).unwrap_or(64);
        let identifier = latin1(&head[..end]);
        let parsed = (|| {
            let rest = identifier.strip_prefix("Inno Setup Messages (")?;
            let (numbers, tail) = rest.split_once(')')?;
            let u = match tail {
                "" => false,
                " (u)" => true,
                _ => return None,
            };
            let parts: Vec<&str> = numbers.split('.').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
                return None;
            }
            let n = |s: &str| s.parse::<u32>().ok();
            Some(((n(parts[0])?, n(parts[1])?, n(parts[2])?), u))
        })();
        let version = match parsed {
            Some((version, u)) if u == unicode => version,
            _ => {
                return Err(format!(
                    "The messages have the identifier {}, which this Setup does not read.",
                    crate::value::str_repr(&identifier)
                ))
            }
        };
        let word = |k: usize| u32::from_le_bytes([data[k], data[k + 1], data[k + 2], data[k + 3]]);
        let count = word(64) as usize;
        let total = word(68);
        let inverse = word(72);
        let crc = word(76);
        if total != !inverse || total as usize != data.len() {
            return Err("The size of the messages does not match.".into());
        }
        let strings = &data[80..];
        let width = if unicode { 2 } else { 1 };
        if crc32fast::hash(strings) != crc || strings.len() < width || strings[strings.len() - width..].iter().any(|b| *b != 0) {
            return Err("The messages fail their CRC check.".into());
        }
        let text = codec::decode(strings, if unicode { "utf-16le" } else { codec_name })
            .map_err(|e| format!("The messages cannot be decoded: {}", e))?;
        let texts: Vec<String> = text.split('\0').map(String::from).collect();
        if texts.len() - 1 < count {
            return Err("The messages are fewer than their count.".into());
        }
        let list = MESSAGE_LISTS.iter().position(|(v, c, ..)| *v == version && *c == count);
        Ok(SetupMessages { identifier, version, texts: texts[..count].to_vec(), list })
    }

    /// `named`: the message with the given name of `SetupMessageName`.
    pub fn named(&self, name: &str) -> Option<&str> {
        let list = &MESSAGE_LISTS[self.list?];
        let index = SETUP_MESSAGE_NAMES.iter().position(|n| *n == name)?;
        self.texts.get(list.4[index]).map(String::as_str)
    }
}

// ---------------------------------------------------------------------------------------------
// entries

fn condition(reader: &mut Reader, ctx: &Ctx) -> Result<V> {
    let v = &ctx.version;
    let mut r = Rec::new();
    let value = if v.ge(2, 0, 0) || v.isx() && v.ge(1, 3, 8) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Components", value);
    let value = if v.ge(2, 0, 0) || v.isx() && v.ge(1, 3, 17) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Tasks", value);
    let value = if v.ge(4, 0, 1) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Languages", value);
    let value = if v.ge(4, 0, 0) || v.isx() && v.ge(1, 3, 24) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Check", value);
    if v.ge(4, 1, 0) {
        r.set("AfterInstall", s(ctx.read_string(reader)?));
        r.set("BeforeInstall", s(ctx.read_string(reader)?));
    } else {
        r.set("AfterInstall", V::None);
        r.set("BeforeInstall", V::None);
    }
    Ok(V::Rec(r))
}

/// `SetupCustomMessage`: the record, the language index and the raw value.
pub fn custom_message(reader: &mut Reader, ctx: &Ctx, languages: &[SetupLanguage]) -> Result<(Rec, i32, Vec<u8>)> {
    let mut r = Rec::new();
    r.set("EncodedName", s(ctx.read_string(reader)?));
    let raw = reader.read_length_prefixed()?.to_vec();
    let index = reader.i32()?;
    // Python indexing: negative indices count from the end.
    let len = languages.len() as i64;
    let k = if index < 0 { index + len } else { index };
    let codec_name = if k >= 0 && k < len { languages[k as usize].codepage.clone() } else { "latin1".to_string() };
    let value = match codec::decode(&raw, &codec_name) {
        Ok(text) => text,
        Err(_) => latin1(&raw),
    };
    r.set("Value", s(value));
    Ok((r, index as i32, raw))
}

pub fn permission(reader: &mut Reader) -> Result<Rec> {
    let mut r = Rec::new();
    r.set("Permission", b(reader.read_length_prefixed()?));
    Ok(r)
}

pub fn setup_type(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Description", s(ctx.read_string(reader)?));
    let value = if v.ge(4, 0, 1) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Languages", value);
    let value = if v.ge(4, 0, 0) || v.isx() && v.ge(1, 3, 24) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Check", value);
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("CustsomTypeCode", u(reader.u8()?));
    if v.ge(4, 0, 3) {
        r.set("SetupType", SETUP_TYPE_ENUM.make(reader.u8()? as i64)?);
    } else {
        r.set("SetupType", SETUP_TYPE_ENUM.of("User"));
    }
    r.set("Size", u(if v.ge(4, 0, 0) { reader.u64()? } else { reader.u32()? }));
    Ok(r)
}

pub fn component(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Description", s(ctx.read_string(reader)?));
    r.set("Types", s(ctx.read_string(reader)?));
    let value = if v.ge(4, 0, 1) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Languages", value);
    let value = if v.ge(4, 0, 0) || v.isx() && v.ge(1, 3, 24) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Check", value);
    let value = if v.ge(4, 0, 0) { u(reader.u64()?) } else { V::None };
    r.set("ExtraDiskSpace", value);
    let level = if v.ge(6, 7, 0) {
        reader.u8()?
    } else if v.ge(4, 0, 0) || v.isx() && v.ge(3, 0, 3) {
        reader.u32()?
    } else {
        0
    };
    r.set("Level", u(level));
    let used = if v.ge(4, 0, 0) || v.isx() && v.ge(3, 0, 4) { reader.u8()? != 0 } else { true };
    r.set("Used", V::Bool(used));
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("Flags", SETUP_FLAGS.make(reader.u8()? as i64)?);
    let size = if v.ge(4, 0, 0) {
        u(reader.u64()?)
    } else if v.ge(2, 0, 0) || v.isx() && v.ge(1, 3, 24) {
        u(reader.u32()?)
    } else {
        V::None
    };
    r.set("Size", size);
    Ok(r)
}

fn flagbits(reader: &mut Reader, def: &'static EnumDef, names: &[&str]) -> Result<u64> {
    let mut flags = 0u64;
    for name in names {
        if reader.read_bit()? {
            flags |= def.value(name) as u64;
        }
    }
    Ok(flags)
}

pub fn task(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Description", s(ctx.read_string(reader)?));
    r.set("GroupDescription", s(ctx.read_string(reader)?));
    r.set("Components", s(ctx.read_string(reader)?));
    let value = if v.ge(4, 0, 1) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Languages", value);
    let value = if v.ge(4, 0, 0) || v.isx() && v.ge(1, 3, 24) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Check", value);
    let level = if v.ge(6, 7, 0) {
        reader.u8()?
    } else if v.ge(4, 0, 0) || v.isx() && v.ge(3, 0, 3) {
        reader.u32()?
    } else {
        0
    };
    r.set("Level", u(level));
    let used = if v.ge(4, 0, 0) || v.isx() && v.ge(3, 0, 4) { reader.u8()? != 0 } else { true };
    r.set("Used", V::Bool(used));
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    let mut names = vec!["Exclusive", "Unchecked"];
    if v.ge(2, 0, 5) {
        names.push("Restart");
    }
    if v.ge(2, 0, 6) {
        names.push("CheckedOne");
    }
    if v.ge(4, 2, 3) {
        names.push("DontInheritCheck");
    }
    r.set("Flags", V::Flags(&SETUP_TASK_FLAGS, flagbits(reader, &SETUP_TASK_FLAGS, &names)?));
    reader.byte_align();
    Ok(r)
}

pub fn directory(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        r.set("UncompressedSize", u(reader.u32()?));
    }
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Condition", condition(reader, ctx)?);
    if v.ge(4, 0, 11) && v.lt(4, 1, 0) {
        r.set("Permissions", s(ctx.read_string(reader)?));
    }
    if v.ge(2, 0, 11) {
        r.set("Attributes", u(reader.u32()?));
    }
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    if v.ge(4, 1, 0) {
        r.set("Permissions", u(reader.u16()?));
    }
    let names = ["NeverUninstall", "DeleteAfterInstall", "AlwaysUninstall", "SetNtfsCompression", "UnsetNtfsCompression"];
    r.set("Flags", V::Flags(&SETUP_DIRECTORY_FLAGS, flagbits(reader, &SETUP_DIRECTORY_FLAGS, &names)?));
    reader.byte_align();
    Ok(r)
}

pub fn is_signature(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let mut r = Rec::new();
    r.set("PublicX", s(ctx.read_string(reader)?));
    r.set("PublicY", s(ctx.read_string(reader)?));
    r.set("RuntimeID", s(ctx.read_string(reader)?));
    Ok(r)
}

fn file_verification(reader: &mut Reader, v: &InnoVersion) -> Result<V> {
    let _ = v;
    let mut r = Rec::new();
    r.set("ISSigAllowedKeys", s(read_ascii(reader)?));
    r.set("Hash", b(reader.read_exactly(32)?));
    r.set("Type", SETUP_FILE_VERIFICATION_TYPE.make_or(reader.u8()? as i64, "Nothing"));
    Ok(V::Rec(r))
}

pub fn setup_file(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    let value = if v.lt(1, 3, 0) { u(reader.u32()?) } else { V::None };
    r.set("UncompressedSize", value);
    r.set("Source", s(ctx.read_string(reader)?));
    r.set("Destination", s(ctx.read_string(reader)?));
    r.set("InstallFontName", s(ctx.read_string(reader)?));
    let value = if v.ge(5, 2, 5) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("StrongAssemblyName", value);
    r.set("Condition", condition(reader, ctx)?);
    if v.ge(6, 5, 0) {
        r.set("Excludes", s(ctx.read_string(reader)?));
        r.set("DownloadISSigSource", s(ctx.read_string(reader)?));
        r.set("DownloadUserName", s(ctx.read_string(reader)?));
        r.set("DownloadPassword", s(ctx.read_string(reader)?));
        r.set("ExtractArchivePassword", s(ctx.read_string(reader)?));
        r.set("Verification", file_verification(reader, v)?);
    } else {
        for name in ["Excludes", "DownloadISSigSource", "DownloadUserName", "DownloadPassword", "ExtractArchivePassword", "Verification"] {
            r.set(name, V::None);
        }
    }
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("Location", u(reader.u32()?));
    r.set("Attributes", u(reader.u32()?));
    r.set("ExternalSize", u(if v.ge(4, 0, 0) { reader.u64()? } else { reader.u32()? }));
    let f = |name: &str| SETUP_FILE_FLAGS.value(name) as u64;
    let mut flags = 0u64;
    r.set("Flags", V::Flags(&SETUP_FILE_FLAGS, 0));
    if v.lt(3, 0, 5) {
        let copy = SETUP_FILE_COPY_MODE.make_or(reader.u8()? as i64, "Normal").as_int();
        match copy {
            0 => flags |= f("PromptIfOlder"),
            1 => flags |= f("OnlyIfDoesntExist") | f("PromptIfOlder"),
            2 => flags |= f("IgnoreVersion") | f("PromptIfOlder"),
            _ => {}
        }
    }
    let value = if v.ge(4, 1, 0) { u(reader.u16()?) } else { V::None };
    r.set("Permissions", value);
    let value = if v.ge4(7, 0, 0, 3) { SETUP_ENTRY_BITNESS.make(reader.u8()? as i64)? } else { V::None };
    r.set("Bitness", value);
    let flagstart = reader.tell();
    let mut names = vec!["ConfirmOverwrite", "NeverUninstall", "RestartReplace", "DeleteAfterInstall"];
    if v.bits() > 16 {
        names.extend(["RegisterServer", "RegisterTypeLib", "SharedFile"]);
    }
    if v.lt(2, 0, 0) && !v.isx() {
        names.push("IsReadmeFile");
    }
    names.extend(["CompareTimeStamp", "FontIsNotTrueType"]);
    if v.ge(1, 2, 5) {
        names.push("SkipIfSourceDoesntExist");
    }
    if v.ge(1, 2, 6) {
        names.push("OverwriteReadOnly");
    }
    if v.ge(1, 3, 21) {
        names.extend(["OverwriteSameVersion", "CustomDestName"]);
    }
    if v.ge(1, 3, 25) {
        names.push("OnlyIfDestFileExists");
    }
    if v.ge(2, 0, 5) {
        names.push("NoRegError");
    }
    if v.ge(3, 0, 1) {
        names.push("UninsRestartDelete");
    }
    if v.ge(3, 0, 5) {
        names.extend(["OnlyIfDoesntExist", "IgnoreVersion", "PromptIfOlder"]);
    }
    if v.ge(4, 0, 0) || v.isx() && v.ge4(3, 0, 6, 1) {
        names.push("DontCopy");
    }
    if v.ge(4, 0, 5) {
        names.push("UninsRemoveReadOnly");
    }
    if v.ge(4, 1, 8) {
        names.push("RecurseSubDirsExternal");
    }
    if v.ge(4, 2, 1) {
        names.push("ReplaceSameVersionIfContentsDiffer");
    }
    if v.ge(4, 2, 5) {
        names.push("DontVerifyChecksum");
    }
    if v.ge(5, 0, 3) {
        names.push("UninsNoSharedFilePrompt");
    }
    if v.ge(5, 1, 0) {
        names.push("CreateAllSubDirs");
    }
    if v.ge(5, 1, 2) && v.lt4(7, 0, 0, 3) {
        names.extend(["Bits32", "Bits64"]);
    }
    if v.ge(5, 2, 0) {
        names.extend(["ExternalSizePreset", "SetNtfsCompression", "UnsetNtfsCompression"]);
    }
    if v.ge(5, 2, 5) {
        names.push("GacInstall");
    }
    if v.ge(6, 5, 0) {
        names.extend(["Download", "ExtractArchive"]);
    }
    flags |= flagbits(reader, &SETUP_FILE_FLAGS, &names)?;
    reader.byte_align();
    if v.ge(6, 7, 0) {
        let consumed = reader.tell() - flagstart;
        if consumed < 8 {
            reader.seekrel((8 - consumed) as i64);
        }
    } else if reader.tell() - flagstart == 3 {
        reader.u8()?;
    }
    r.set("Flags", V::Flags(&SETUP_FILE_FLAGS, flags));
    r.set("Type", SETUP_FILE_TYPE.make(reader.u8()? as i64)?);
    Ok(r)
}

pub fn icon(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        reader.u32()?;
    }
    for name in ["Name", "FileName", "Parameters", "WorkingDir", "IconFile", "Comment"] {
        r.set(name, s(ctx.read_string(reader)?));
    }
    r.set("Condition", condition(reader, ctx)?);
    let value = if v.ge(5, 3, 5) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("AppUserModelId", value);
    let value = if v.ge(6, 1, 0) { s(reader.read_guid()?) } else { V::None };
    r.set("AppUserModelToastActivatorCLSID", value);
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("IconIndex", V::Int(reader.i32()? as i128));
    r.set("ShowCommand", V::Int(if v.ge(1, 3, 24) { reader.i32()? } else { 1 } as i128));
    if v.ge(1, 3, 15) {
        r.set("CloseOnExit", SETUP_ICON_CLOSE_SETTING.make_or(reader.u8()? as i64, "NoSetting"));
    } else {
        r.set("CloseOnExit", SETUP_ICON_CLOSE_SETTING.of("NoSetting"));
    }
    r.set("HotKey", u(if v.ge(2, 0, 7) { reader.u16()? } else { 0 }));
    let mut names = vec!["NeverUninstall"];
    if v.lt(1, 3, 26) {
        names.push("RunMinimized");
    }
    names.push("CreateOnlyIfFileExists");
    if v.bits() > 16 {
        names.push("UseAppPaths");
    }
    if v.ge(5, 0, 3) && v.lt(6, 3, 0) {
        names.push("FolderShortcut");
    }
    if v.ge(5, 4, 2) {
        names.push("ExcludeFromShowInNewInstall");
    }
    if v.ge(5, 5, 0) {
        names.push("PreventPinning");
    }
    if v.ge(6, 1, 0) {
        names.push("HasAppUserModelToastActivatorCLSID");
    }
    r.set("Flags", V::Flags(&SETUP_ICON_FLAGS, flagbits(reader, &SETUP_ICON_FLAGS, &names)?));
    reader.byte_align();
    Ok(r)
}

pub fn ini_entry(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        reader.u8()?;
    }
    let mut ini = ctx.read_string(reader)?;
    if ini.is_empty() {
        ini = "{windows}/WIN.INI".to_string();
    }
    r.set("IniFile", s(ini));
    r.set("Section", s(ctx.read_string(reader)?));
    r.set("Key", s(ctx.read_string(reader)?));
    r.set("Value", s(ctx.read_string(reader)?));
    r.set("Condition", condition(reader, ctx)?);
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("Flags", SETUP_INI_FLAGS.make(reader.u8()? as i64)?);
    Ok(r)
}

pub fn registry_entry(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        reader.u32()?;
    }
    r.set("Key", s(ctx.read_string(reader)?));
    let value = if v.bits() > 16 { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Name", value);
    let raw = reader.read_length_prefixed()?.to_vec();
    r.set("Value", V::Bytes(raw.clone()));
    r.set("Condition", condition(reader, ctx)?);
    if v.ge(4, 0, 11) && v.lt(4, 1, 0) {
        r.set("Permissions", b(reader.read_length_prefixed()?));
    }
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    let value = if v.bits() > 16 { u(reader.u32()? & 0x7FFF_FFFF) } else { V::None };
    r.set("Hive", value);
    let value = if v.ge(4, 1, 0) { u(reader.u16()?) } else { V::None };
    r.set("Permissions", value);
    let kind = SETUP_REGISTRY_TYPE.make(reader.u8()? as i64)?;
    let k = kind.as_int();
    r.set("Type", kind);
    if k == 0 || k == 4 {
        r.set("ValueText", V::None);
    } else {
        r.set("ValueText", s(ctx.decode(&raw)));
    }
    let value = if v.ge4(7, 0, 0, 3) { SETUP_ENTRY_BITNESS.make(reader.u8()? as i64)? } else { V::None };
    r.set("Bitness", value);
    let mut names = Vec::new();
    if v.bits() > 16 {
        names.extend(["CreateValueIfDoesntExist", "UninsDeleteValue"]);
    }
    names.extend(["UninsClearValue", "UninsDeleteEntireKey", "UninsDeleteEntireKeyIfEmpty"]);
    if v.ge(1, 2, 6) {
        names.push("PreserveStringType");
    }
    if v.ge(1, 3, 9) {
        names.extend(["DeleteKey", "DeleteValue"]);
    }
    if v.ge(1, 3, 12) {
        names.push("NoError");
    }
    if v.ge(1, 3, 16) {
        names.push("DontCreateKey");
    }
    if v.ge(5, 1, 0) && v.lt4(7, 0, 0, 3) {
        names.extend(["Bits32", "Bits64"]);
    }
    r.set("Flags", V::Flags(&SETUP_REGISTRY_FLAGS, flagbits(reader, &SETUP_REGISTRY_FLAGS, &names)?));
    reader.byte_align();
    Ok(r)
}

pub fn delete_entry(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        reader.u32()?;
    }
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Condition", condition(reader, ctx)?);
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("Type", SETUP_DELETE_TYPE.make(reader.u8()? as i64)?);
    Ok(r)
}

pub fn run_entry(reader: &mut Reader, ctx: &Ctx) -> Result<Rec> {
    let v = &ctx.version;
    let mut r = Rec::new();
    if v.lt(1, 3, 0) {
        reader.u8()?;
    }
    r.set("Name", s(ctx.read_string(reader)?));
    r.set("Parameters", s(ctx.read_string(reader)?));
    r.set("WorkingDir", s(ctx.read_string(reader)?));
    let value = if v.ge(1, 3, 9) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("RunOnceId", value);
    let value = if v.ge(2, 0, 2) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("StatusMessage", value);
    let value = if v.ge(5, 1, 13) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Verb", value);
    let value = if v.ge(2, 0, 0) || v.isx() { s(ctx.read_string(reader)?) } else { V::None };
    r.set("Description", value);
    r.set("Condition", condition(reader, ctx)?);
    let value = if v.ge4(7, 0, 0, 1) { s(ctx.read_string(reader)?) } else { V::None };
    r.set("OnLog", value);
    r.set("WindowsVersion", win_ver_range(reader, v)?);
    r.set("ShowCommand", u(if v.ge(1, 3, 24) { reader.u32()? } else { 0 }));
    r.set("Wait", SETUP_RUN_WAIT.make(reader.u8()? as i64)?);
    let value = if v.ge4(7, 0, 0, 3) { SETUP_ENTRY_BITNESS.make(reader.u8()? as i64)? } else { V::None };
    r.set("Bitness", value);
    let mut names = Vec::new();
    if v.ge(1, 2, 3) {
        names.push("ShellExec");
    }
    if v.ge(1, 3, 9) || v.isx() && v.ge(1, 3, 8) {
        names.push("SkipIfDoesntExist");
    }
    if v.ge(2, 0, 0) {
        names.extend(["PostInstall", "Unchecked", "SkipIfSilent", "SkipIfNotSilent"]);
    }
    if v.ge(2, 0, 8) {
        names.push("HideWizard");
    }
    if v.ge(5, 1, 10) && v.lt4(7, 0, 0, 3) {
        names.extend(["Bits32", "Bits64"]);
    }
    if v.ge(5, 2, 0) {
        names.push("RunAsOriginalUser");
    }
    if v.ge(6, 1, 0) {
        names.push("DontLogParameters");
    }
    if v.ge(6, 3, 0) {
        names.push("LogOutput");
    }
    r.set("Flags", V::Flags(&SETUP_RUN_FLAGS, flagbits(reader, &SETUP_RUN_FLAGS, &names)?));
    reader.byte_align();
    Ok(r)
}

// ---------------------------------------------------------------------------------------------
// TSetup

/// `SetupDirective`: a yes-or-no directive.
#[derive(Clone, Debug, PartialEq)]
pub struct SetupDirective {
    pub answer: Option<bool>,
    pub expression: String,
}

impl SetupDirective {
    pub fn read(text: Option<&str>, flag: bool) -> SetupDirective {
        let Some(text) = text.filter(|t| !t.is_empty()) else {
            return SetupDirective { answer: Some(flag), expression: String::new() };
        };
        let folded = if text.is_ascii() { text.to_ascii_lowercase() } else { text.to_string() };
        match folded.as_str() {
            "1" | "yes" | "true" => SetupDirective { answer: Some(true), expression: String::new() },
            "0" | "no" | "false" => SetupDirective { answer: Some(false), expression: String::new() },
            _ => SetupDirective { answer: None, expression: text.to_string() },
        }
    }
}

/// `TSetup`: the setup header and all entries.
pub struct TSetup {
    pub header: SetupHeader,
    pub languages: Vec<SetupLanguage>,
    pub unicode: bool,
    pub codec: String,
    pub custom_messages: Vec<Rec>,
    /// `SetupCustomMessage.get_language_index()` of each custom message.
    pub custom_message_languages: Vec<i32>,
    /// `SetupCustomMessage.get_raw_value()` of each custom message.
    pub custom_message_raw: Vec<Vec<u8>>,
    pub permissions: Vec<Rec>,
    pub types: Vec<Rec>,
    pub components: Vec<Rec>,
    pub tasks: Vec<Rec>,
    pub directories: Vec<Rec>,
    pub is_signatures: Vec<Rec>,
    pub files: Vec<Rec>,
    pub icons: Vec<Rec>,
    pub ini_entries: Vec<Rec>,
    pub registry_entries: Vec<Rec>,
    pub delete_entries: Vec<Rec>,
    pub uninstall_delete_entries: Vec<Rec>,
    pub run_entries: Vec<Rec>,
    pub uninstall_run_entries: Vec<Rec>,
    pub wizard_images_large: Vec<Vec<u8>>,
    pub wizard_images_small: Vec<Vec<u8>>,
    pub decompress_dll: Option<Vec<u8>>,
    pub seven_zip_dll: Option<Vec<u8>>,
    pub decryption_dll: Option<Vec<u8>>,
    messages: std::cell::RefCell<Vec<(usize, std::result::Result<SetupMessages, String>)>>,
}

impl TSetup {
    pub fn parse(data: &[u8], v: &InnoVersion, encryption: Option<&EncryptionHeader>) -> Result<TSetup> {
        let mut reader = Reader::new(data);
        let reader = &mut reader;
        let mut header = SetupHeader::parse(reader, v, encryption)?;
        let count = |name: &str| header.rec.u64(name);
        let mut languages = Vec::new();
        for _ in 0..count("LanguageCount") {
            languages.push(SetupLanguage::parse(reader, v)?);
        }
        let codec_name = if v.unicode() {
            "utf-16le".to_string()
        } else if languages.is_empty() {
            "cp1252".to_string()
        } else if languages.iter().any(|l| l.codepage == "cp1252") {
            "cp1252".to_string()
        } else {
            languages[0].codepage.clone()
        };
        if v.ascii() {
            header.recode_strings(&codec_name)?;
        } else {
            header.recode_strings("utf-16le")?;
        }
        let mut setup = TSetup {
            header,
            languages,
            unicode: v.unicode(),
            codec: codec_name.clone(),
            custom_messages: Vec::new(),
            custom_message_languages: Vec::new(),
            custom_message_raw: Vec::new(),
            permissions: Vec::new(),
            types: Vec::new(),
            components: Vec::new(),
            tasks: Vec::new(),
            directories: Vec::new(),
            is_signatures: Vec::new(),
            files: Vec::new(),
            icons: Vec::new(),
            ini_entries: Vec::new(),
            registry_entries: Vec::new(),
            delete_entries: Vec::new(),
            uninstall_delete_entries: Vec::new(),
            run_entries: Vec::new(),
            uninstall_run_entries: Vec::new(),
            wizard_images_large: Vec::new(),
            wizard_images_small: Vec::new(),
            decompress_dll: None,
            seven_zip_dll: None,
            decryption_dll: None,
            messages: std::cell::RefCell::new(Vec::new()),
        };
        if setup.directive("Uninstallable").answer == Some(true) {
            setup.header.flags |= 1u128 << header_flag("Uninstallable").0;
        }
        if v.lt(4, 0, 0) {
            setup.load_wizard_and_decompressor(reader, v)?;
        }
        let ctx = Ctx::new(*v, &codec_name);
        let n = |s: &TSetup, name: &str| s.header.rec.u64(name);
        for _ in 0..n(&setup, "MessageCount") {
            let (m, language, raw) = custom_message(reader, &ctx, &setup.languages)?;
            setup.custom_messages.push(m);
            setup.custom_message_languages.push(language);
            setup.custom_message_raw.push(raw);
        }
        for _ in 0..n(&setup, "PermissionCount") {
            setup.permissions.push(permission(reader)?);
        }
        for _ in 0..n(&setup, "TypeCount") {
            setup.types.push(setup_type(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "ComponentCount") {
            setup.components.push(component(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "TaskCount") {
            setup.tasks.push(task(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "DirectoryCount") {
            setup.directories.push(directory(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "ISSigCount") {
            setup.is_signatures.push(is_signature(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "FileCount") {
            setup.files.push(setup_file(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "IconCount") {
            setup.icons.push(icon(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "IniEntryCount") {
            setup.ini_entries.push(ini_entry(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "RegistryCount") {
            setup.registry_entries.push(registry_entry(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "DeleteCount") {
            setup.delete_entries.push(delete_entry(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "UninstallDeleteCount") {
            setup.uninstall_delete_entries.push(delete_entry(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "RunCount") {
            setup.run_entries.push(run_entry(reader, &ctx)?);
        }
        for _ in 0..n(&setup, "UninstallRunCount") {
            setup.uninstall_run_entries.push(run_entry(reader, &ctx)?);
        }
        if v.ge(4, 0, 0) {
            setup.load_wizard_and_decompressor(reader, v)?;
        }
        Ok(setup)
    }

    fn load_wizard_images(reader: &mut Reader, v: &InnoVersion) -> Result<Vec<Vec<u8>>> {
        let count = if v.ge(5, 6, 0) { reader.u32()? } else { 1 };
        let mut images = Vec::new();
        for _ in 0..count {
            images.push(reader.read_length_prefixed()?.to_vec());
        }
        if v.lt(5, 6, 0) && !images.is_empty() && images[0].is_empty() {
            images.clear();
        }
        Ok(images)
    }

    fn load_wizard_and_decompressor(&mut self, reader: &mut Reader, v: &InnoVersion) -> Result<()> {
        self.wizard_images_large = Self::load_wizard_images(reader, v)?;
        if v.ge(2, 0, 0) || v.isx() {
            self.wizard_images_small = Self::load_wizard_images(reader, v)?;
        }
        let method = self.header.rec.v("CompressionMethod").enum_name();
        let crypto = self.header.has_flag("EncryptionUsed") && v.lt(6, 4, 0);
        let has7zip = self.header.rec.v("SevenZipLibraryName").truthy();
        let has_dll = method == Some("BZip2") || (method == Some("Flate") && v.ge(4, 2, 6));
        // `method == LZMA1 and version == (4, 1, 5)` never holds for the named tuple.
        self.decompress_dll = if has_dll { Some(reader.read_length_prefixed()?.to_vec()) } else { None };
        self.seven_zip_dll = if has7zip { Some(reader.read_length_prefixed()?.to_vec()) } else { None };
        self.decryption_dll = if crypto { Some(reader.read_length_prefixed()?.to_vec()) } else { None };
        Ok(())
    }

    /// `SetupHeader.directive`.
    pub fn directive(&self, name: &str) -> SetupDirective {
        let (field, flag) = match name {
            "Uninstallable" => ("Uninstallable", "Uninstallable"),
            "CreateUninstallRegKey" => ("CreateUninstallRegistryKey", "CreateUninstallRegKey"),
            "ChangesEnvironment" => ("ChangesEnvironment", "ChangesEnvironment"),
            "ChangesAssociations" => ("ChangesAssociations", "ChangesAssociations"),
            _ => panic!("unknown directive {}", name),
        };
        SetupDirective::read(self.header.rec.str(field), self.header.has_flag(flag))
    }

    /// `wizard_texts`: the license and the information texts of a language.
    pub fn wizard_texts(&self, language: Option<usize>) -> (String, String, String) {
        let h = &self.header;
        let base = (
            h.license.clone().unwrap_or_default(),
            h.rec.str("InfoHead").unwrap_or_default().to_string(),
            h.rec.str("InfoTail").unwrap_or_default().to_string(),
        );
        let Some(k) = language.filter(|k| *k < self.languages.len()) else { return base };
        let l = &self.languages[k].rec;
        let pick = |own: Option<&str>, fallback: String| match own {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => fallback,
        };
        (
            pick(l.str("LicenseText"), base.0),
            pick(l.str("InfoBefore"), base.1),
            pick(l.str("InfoAfter"), base.2),
        )
    }

    /// `messages`: the compiled messages of a language; a failure is remembered.
    pub fn messages(&self, language: usize) -> std::result::Result<SetupMessages, String> {
        if let Some((_, known)) = self.messages.borrow().iter().find(|(k, _)| *k == language) {
            return known.clone();
        }
        let result = match self.languages.get(language) {
            Some(l) => SetupMessages::parse(&l.compiled_messages, self.unicode, &self.codec),
            None => Err("list index out of range".to_string()),
        };
        self.messages.borrow_mut().push((language, result.clone()));
        result
    }

    /// `struct_to_json(setup_info)`.
    pub fn to_json(&self) -> crate::json::Json {
        use crate::json::Json;
        let list = |items: &[Rec]| Json::Array(items.iter().map(Rec::to_json).collect());
        let mut header = self.header.rec.to_json();
        if let Json::Object(fields) = &mut header {
            for (k, value) in fields.iter_mut() {
                if k == "Flags" {
                    *value = Json::Array(header_flag_names(self.header.flags).into_iter().map(Json::str).collect());
                }
            }
        }
        Json::Object(vec![
            ("Header".into(), header),
            ("Languages".into(), Json::Array(self.languages.iter().map(|l| l.rec.to_json()).collect())),
            ("Codec".into(), Json::Str(self.codec.clone())),
            ("CustomMessages".into(), list(&self.custom_messages)),
            ("Permissions".into(), list(&self.permissions)),
            ("Types".into(), list(&self.types)),
            ("Components".into(), list(&self.components)),
            ("Tasks".into(), list(&self.tasks)),
            ("Directories".into(), list(&self.directories)),
            ("ISSignatures".into(), list(&self.is_signatures)),
            ("Files".into(), list(&self.files)),
            ("Icons".into(), list(&self.icons)),
            ("IniEntries".into(), list(&self.ini_entries)),
            ("RegistryEntries".into(), list(&self.registry_entries)),
            ("DeleteEntries".into(), list(&self.delete_entries)),
            ("UninstallDeleteEntries".into(), list(&self.uninstall_delete_entries)),
            ("RunEntries".into(), list(&self.run_entries)),
            ("UninstallRunEntries".into(), list(&self.uninstall_run_entries)),
        ])
    }
}

// ---------------------------------------------------------------------------------------------
// TData

pub fn data_entry(reader: &mut Reader, v: &InnoVersion) -> Result<Rec> {
    let mut r = Rec::new();
    let first = reader.u32()?;
    let last = reader.u32()?;
    r.set("FirstSlice", u(first));
    r.set("LastSlice", u(last));
    r.set("ChunkOffset", u(if v.lt(6, 5, 2) { reader.u32()? } else { reader.u64()? }));
    if v.lt(4, 0, 0) && (first < 1 || last < 1) {
        return Err(Error::Value(format!("Unexpected slice {}:{}", first, last)));
    }
    if v.ge(4, 0, 1) {
        r.set("Offset", u(reader.u64()?));
    }
    if v.ge(4, 0, 0) {
        r.set("FileSize", u(reader.u64()?));
        r.set("ChunkSize", u(reader.u64()?));
    } else {
        r.set("FileSize", u(reader.u32()?));
        r.set("ChunkSize", u(reader.u32()?));
    }
    let (kind, size) = if v.ge(6, 4, 0) {
        ("SHA256", 32)
    } else if v.ge(5, 3, 9) {
        ("SHA1", 20)
    } else if v.ge(4, 2, 0) {
        ("MD5", 16)
    } else if v.ge(4, 0, 1) {
        ("CRC32", 4)
    } else {
        ("Adler32", 4)
    };
    r.set("ChecksumType", CHECKSUM_TYPE.of(kind));
    r.set("Checksum", b(reader.read(size)));
    let time = if v.bits() == 16 {
        let stamp = reader.u32()? as u32;
        match crate::extract::date::DateTime::from_dos(stamp) {
            Some(d) => V::Date(d.isoformat()),
            None => return Err(Error::Value("day is out of range for month".into())),
        }
    } else {
        filetime(reader.u64()?)
    };
    r.set("FileTime", time);
    r.set("FileVersionMs", u(reader.u32()?));
    r.set("FileVersionLs", u(reader.u32()?));
    r.set("Flags", u(0));
    let flag_start = reader.tell();
    let mut names = vec!["VersionInfoValid"];
    if v.lt(6, 4, 3) {
        names.push("VersionInfoNotValid");
    }
    if v.lt(4, 0, 1) {
        names.push("BZipped");
    }
    if v.ge(4, 0, 10) {
        names.push("TimeStampInUTC");
    }
    if v.ge(4, 1, 0) && v.lt(6, 4, 3) {
        names.push("IsUninstallerExe");
    }
    if v.ge(4, 1, 8) {
        names.push("CallInstructionOptimized");
    }
    if v.ge(4, 2, 0) && v.lt(6, 4, 3) {
        names.push("ApplyTouchDateTime");
    }
    if v.ge(4, 2, 2) {
        names.push("ChunkEncrypted");
    }
    if v.ge(4, 2, 5) {
        names.push("ChunkCompressed");
    }
    if v.ge(5, 1, 13) && v.lt(6, 4, 3) {
        names.push("SolidBreak");
    }
    if v.ge(5, 5, 7) && v.lt(6, 3, 0) {
        names.extend(["Sign", "SignOnce"]);
    }
    let flags = flagbits(reader, &SETUP_DATA_ENTRY_FLAGS, &names)?;
    // The attribute starts as the integer 0 and stays one when no flag is set.
    r.set("Flags", if flags == 0 { u(0) } else { V::Flags(&SETUP_DATA_ENTRY_FLAGS, flags) });
    reader.byte_align();
    let f = |name: &str| SETUP_DATA_ENTRY_FLAGS.value(name) as u64;
    if v.ge(6, 3, 0) && v.lt(6, 4, 3) {
        if (reader.tell() - flag_start) % 2 == 1 {
            reader.u8()?;
        }
        r.set("SignMode", SETUP_SIGN_MODE.make(reader.u8()? as i64)?);
    } else if flags & f("SignOnce") != 0 {
        r.set("SignMode", SETUP_SIGN_MODE.of("Once"));
    } else if flags & f("Sign") != 0 {
        r.set("SignMode", SETUP_SIGN_MODE.of("Yes"));
    } else {
        r.set("SignMode", SETUP_SIGN_MODE.of("NoSetting"));
    }
    Ok(r)
}

/// `refinery.lib.dt.filetime` as the JSON writer prints it: an aware date in UTC.
fn filetime(value: u64) -> V {
    if value == 0 {
        return V::None;
    }
    let micros = value / 10;
    let seconds = (micros / 1_000_000) as i64;
    // 1601-01-01 is 11644473600 seconds before the epoch.
    match crate::extract::date::DateTime::from_timestamp_utc(seconds - 11_644_473_600) {
        Some(d) => V::Date(format!("{}+00:00", d.isoformat())),
        None => V::None,
    }
}

/// `filetime` as the `datetime` that `_pack` turns into the date variable.
pub fn date_text(value: &V) -> Option<String> {
    match value {
        V::Date(s) => Some(s.clone()),
        _ => None,
    }
}

pub struct TData {
    pub entries: Vec<Rec>,
}

impl TData {
    pub fn parse(data: &[u8], v: &InnoVersion) -> Result<TData> {
        let mut reader = Reader::new(data);
        let mut entries = Vec::new();
        while !reader.eof() {
            entries.push(data_entry(&mut reader, v)?);
        }
        Ok(TData { entries })
    }

    pub fn to_json(&self) -> crate::json::Json {
        use crate::json::Json;
        Json::Object(vec![("DataEntries".into(), Json::Array(self.entries.iter().map(Rec::to_json).collect()))])
    }
}

