# AuthUX ARM64: pantalla de inicio estilo Windows 7 para Windows 11 24H2 ARM.
#
#   .\authux_arm64.ps1            Prueba el archivo y lo instala con salvavidas
#   .\authux_arm64.ps1 -Confirmar Todo se ve bien: lo deja fijo
#   .\authux_arm64.ps1 -Quitar    Vuelve a la pantalla normal
#   .\authux_arm64.ps1 -Prueba    Solo prueba que cargue, no cambia nada
#
# Salvavidas: si no confirmas en 10 minutos, o si la VM se reinicia antes,
# Windows vuelve solo a su pantalla normal.
param([switch]$Confirmar, [switch]$Quitar, [switch]$Prueba, [switch]$Cargar)
$ErrorActionPreference = 'Stop'

$app    = "$env:ProgramFiles\AuthUX"
$tarea  = 'AuthUX-Salvavidas'
$copia  = "$app\originales.json"
$base   = 'SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId'
$ps     = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$clases = [ordered]@{
    'Windows.Internal.UI.Logon.Controller.LogonUX'        = '%SystemRoot%\system32\Windows.UI.Logon.dll'
    'Windows.Internal.UI.Logon.Controller.LockScreenHost' = '%SystemRoot%\system32\logoncontroller.dll'
}

function Aviso($t) { Write-Host $t -ForegroundColor Yellow }

# --- Prueba de carga: corre en un proceso aparte, asi si se cae no pasa nada ---
if ($Cargar) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class CargaAuthUX {
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr LoadLibraryW(string f);
    [DllImport("kernel32", CharSet = CharSet.Ansi, SetLastError = true)] static extern IntPtr GetProcAddress(IntPtr m, string n);
    [DllImport("kernel32")] static extern uint SetErrorMode(uint m);
    [DllImport("combase", CharSet = CharSet.Unicode)] static extern int WindowsCreateString(string s, int n, out IntPtr h);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int Fabrica(IntPtr clase, out IntPtr f);
    public static void Probar(string dll, string[] clases) {
        SetErrorMode(0x8003);
        IntPtr m = LoadLibraryW(dll);
        if (m == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr p = GetProcAddress(m, "DllGetActivationFactory");
        if (p == IntPtr.Zero) throw new Exception("Falta DllGetActivationFactory");
        Fabrica f = (Fabrica)Marshal.GetDelegateForFunctionPointer(p, typeof(Fabrica));
        foreach (string c in clases) {
            IntPtr h, o;
            Marshal.ThrowExceptionForHR(WindowsCreateString(c, c.Length, out h));
            Marshal.ThrowExceptionForHR(f(h, out o));
            if (o == IntPtr.Zero) throw new Exception("Sin fabrica para " + c);
            Console.WriteLine("  bien: " + c);
        }
    }
}
'@
    try { [CargaAuthUX]::Probar("$PSScriptRoot\AuthUX.dll", [string[]]@($clases.Keys)) }
    catch { Write-Host "  $($_.Exception.Message)" -ForegroundColor Red; [Environment]::Exit(3) }
    [Environment]::Exit(0)
}

function Probar-Dll {
    $dll = "$PSScriptRoot\AuthUX.dll"
    if (-not (Test-Path $dll)) { Aviso 'No encuentro AuthUX.dll. Deja este script en la carpeta descomprimida.'; return $false }
    $b = [IO.File]::ReadAllBytes($dll)
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ([BitConverter]::ToUInt16($b, $pe + 4) -ne 0xAA64) { Aviso 'AuthUX.dll no es ARM64.'; return $false }

    Write-Host 'Probando que AuthUX cargue bien...' -ForegroundColor Cyan
    $p = Start-Process $ps -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\authux_arm64.ps1`" -Cargar" -NoNewWindow -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(60000)) { $p.Kill(); Aviso 'La prueba se quedo colgada.'; return $false }
    if ($p.ExitCode -ne 0) { Aviso ('La prueba fallo (0x{0:X8}).' -f $p.ExitCode); return $false }
    return $true
}

if ($env:PROCESSOR_ARCHITECTURE -ne 'ARM64') { Aviso 'Esto es solo para Windows ARM. Abre el PowerShell normal, no el x86.'; exit 1 }
$build = [Environment]::OSVersion.Version.Build

if ($Prueba) {
    Write-Host "Windows build $build"
    if (Probar-Dll) { Write-Host 'Prueba superada.' -ForegroundColor Green; exit 0 }
    exit 1
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Aviso 'Abre PowerShell como administradora y vuelve a intentar.'; exit 1 }

# --- Registro: estas claves son de TrustedInstaller. Se abren un momento y
#     luego se les devuelven sus permisos originales. ---
Add-Type -Namespace AuthUX -Name Priv -MemberDefinition '[DllImport("ntdll")] public static extern int RtlAdjustPrivilege(int p, bool on, bool thread, out bool was);'
foreach ($n in 9, 17, 18) { $was = $false; [void][AuthUX.Priv]::RtlAdjustPrivilege($n, $true, $false, [ref]$was) }
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

function Leer-Clave($clase) {
    $k = $hklm.OpenSubKey("$base\$clase")
    if (-not $k) { throw "No existe la clave $clase" }
    try { [pscustomobject]@{ Clase = $clase; Valor = $k.GetValue('DllPath', $null, 'DoNotExpandEnvironmentNames'); Tipo = "$($k.GetValueKind('DllPath'))" } }
    finally { $k.Close() }
}

function Escribir-Clave($clase, $valor, $tipo) {
    $ruta = "$base\$clase"
    $rw = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
    $R  = [Security.AccessControl.RegistryRights]
    $secciones = [Security.AccessControl.AccessControlSections]'Owner, Access'
    $adm = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'

    $k = $hklm.OpenSubKey($ruta, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, $R::ReadPermissions)
    $sddl = $k.GetAccessControl($secciones).GetSecurityDescriptorSddlForm($secciones); $k.Close()
    try {
        $k = $hklm.OpenSubKey($ruta, $rw, $R::TakeOwnership)
        $s = New-Object Security.AccessControl.RegistrySecurity
        $s.SetOwner($adm); $k.SetAccessControl($s); $k.Close()

        $k = $hklm.OpenSubKey($ruta, $rw, ($R::ReadPermissions -bor $R::ChangePermissions))
        $s = $k.GetAccessControl('Access')
        $s.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule $adm, 'FullControl', 'Allow'))
        $k.SetAccessControl($s); $k.Close()

        $k = $hklm.OpenSubKey($ruta, $true)
        $k.SetValue('DllPath', $valor, [Microsoft.Win32.RegistryValueKind]$tipo); $k.Close()
    } finally {
        try {
            $k = $hklm.OpenSubKey($ruta, $rw, ($R::ChangePermissions -bor $R::TakeOwnership))
            $s = New-Object Security.AccessControl.RegistrySecurity
            $s.SetSecurityDescriptorSddlForm($sddl, $secciones)
            $k.SetAccessControl($s); $k.Close()
        } catch { Aviso "Aviso: no pude devolver los permisos de $clase ($($_.Exception.Message))" }
    }
    if ((Leer-Clave $clase).Valor -ne $valor) { throw "No se guardo $clase" }
}

function Volver-Atras {
    $orig = @{}
    if (Test-Path $copia) { foreach ($o in (Get-Content $copia -Raw | ConvertFrom-Json)) { $orig[$o.Clase] = $o } }
    $bien = $true
    foreach ($c in $clases.Keys) {
        $v = $clases[$c]; $t = 'ExpandString'
        if ($orig[$c]) { $v = $orig[$c].Valor; $t = $orig[$c].Tipo }
        try { Escribir-Clave $c $v $t } catch { $bien = $false; Aviso "No pude restaurar ${c}: $($_.Exception.Message)" }
    }
    return $bien
}

function Quitar-Tarea { Unregister-ScheduledTask -TaskName $tarea -Confirm:$false -ErrorAction SilentlyContinue }

if ($Quitar) {
    if (Volver-Atras) {
        Quitar-Tarea
        Write-Host 'Listo: volvio la pantalla normal de Windows.' -ForegroundColor Green
        Write-Host "Despues de reiniciar puedes borrar la carpeta $app"
        exit 0
    }
    exit 1
}

if ($Confirmar) {
    foreach ($c in $clases.Keys) {
        if ((Leer-Clave $c).Valor -ne "$app\AuthUX.dll") { Aviso 'AuthUX no esta activo (quiza ya actuo el salvavidas). No hay nada que confirmar.'; exit 1 }
    }
    Quitar-Tarea
    Write-Host 'Confirmado: tu pantalla de Windows 7 se queda.' -ForegroundColor Green
    exit 0
}

# --- Instalar ---
if ($build -ne 26100) { Aviso "Esto es para 24H2 (26100) y tienes $build. No hago nada."; exit 1 }
if ($PSScriptRoot -eq $app) { Aviso 'Ejecutalo desde la carpeta descomprimida, no desde Program Files.'; exit 1 }
$antes = @(foreach ($c in $clases.Keys) { Leer-Clave $c })
if ($antes | Where-Object { $_.Valor -like '*AuthUX*' }) { Aviso 'AuthUX ya esta puesto. Usa -Quitar primero.'; exit 1 }
Get-ChildItem $PSScriptRoot -File | Unblock-File
if (-not (Probar-Dll)) { Aviso 'No instalo nada. Tu Windows sigue igual.'; exit 1 }

Write-Host ''
Write-Host 'La prueba salio bien. Antes de seguir: ya tienes un snapshot de la VM?' -ForegroundColor Cyan
if ((Read-Host 'Escribe SI para instalar') -ne 'SI') { Aviso 'Cancelado, no cambie nada.'; exit 1 }

New-Item $app -ItemType Directory -Force | Out-Null
Copy-Item "$PSScriptRoot\AuthUX.dll", "$PSScriptRoot\authux_arm64.ps1" $app -Force
ConvertTo-Json -InputObject $antes | Set-Content $copia -Encoding UTF8

# Primero el salvavidas, despues el cambio.
$accion = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$app\authux_arm64.ps1`" -Quitar"
$cuando = @((New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10)), (New-ScheduledTaskTrigger -AtStartup))
$quien  = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$como   = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $tarea -Action $accion -Trigger $cuando -Principal $quien -Settings $como -Force | Out-Null

try { foreach ($c in $clases.Keys) { Escribir-Clave $c "$app\AuthUX.dll" 'ExpandString' } }
catch {
    Aviso "Algo fallo: $($_.Exception.Message)"
    if (Volver-Atras) { Quitar-Tarea; Aviso 'Deje todo como estaba.' } else { Aviso 'El salvavidas lo intentara de nuevo en 10 minutos.' }
    exit 1
}

Write-Host ''
Write-Host 'Puesto. Tienes 10 minutos para probar:' -ForegroundColor Green
Write-Host '  1. Ctrl+Alt+Supr: debe salir la pantalla azul de Windows 7. Dale a Cancelar.'
Write-Host '  2. Bloquea la sesion y vuelve a entrar con tu clave.'
Write-Host '  3. Si todo va bien:  .\authux_arm64.ps1 -Confirmar'
Write-Host 'Si algo se ve mal, usa -Quitar. Si te quedas afuera, espera 10 minutos y reinicia la VM.'
