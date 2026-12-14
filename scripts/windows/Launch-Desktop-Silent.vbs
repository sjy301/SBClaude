' SBClaude - Windowless Protected Desktop Launcher (Windows)
' Invoked by Desktop shortcut "Claude Desktop (Protected)" or claude:// URI callback.
Option Explicit

Dim fso, sh, scriptDir, repoDir, wdScript, pyExe, cmd, uriArg
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoDir = fso.GetParentFolderName(fso.GetParentFolderName(scriptDir))
wdScript = fso.BuildPath(fso.BuildPath(repoDir, "core"), "slot_watchdog.py")

Function FindPython()
    Dim pathStr, dirs, names, d, n, cand, localPy, subf
    pathStr = sh.ExpandEnvironmentStrings("%PATH%")
    dirs = Split(pathStr, ";")
    names = Array("pythonw.exe", "pyw.exe", "python.exe")
    For Each n In names
        For Each d In dirs
            d = Trim(Replace(d, """", ""))
            If Len(d) > 0 And InStr(LCase(d), "windowsapps") = 0 Then
                cand = fso.BuildPath(d, n)
                If fso.FileExists(cand) Then
                    FindPython = cand
                    Exit Function
                End If
            End If
        Next
    Next
    localPy = fso.BuildPath(sh.ExpandEnvironmentStrings("%LOCALAPPDATA%"), "Programs\Python")
    If fso.FolderExists(localPy) Then
        For Each subf In fso.GetFolder(localPy).SubFolders
            For Each n In names
                cand = fso.BuildPath(subf.Path, n)
                If fso.FileExists(cand) Then
                    FindPython = cand
                    Exit Function
                End If
            Next
        Next
    End If
    FindPython = ""
End Function

pyExe = FindPython()
If pyExe = "" Then
    MsgBox "Python 3.10+ was not found in PATH. Please install Python 3 and retry.", vbExclamation, "SBClaude"
    WScript.Quit 1
End If

sh.CurrentDirectory = repoDir
cmd = """" & pyExe & """ """ & wdScript & """ --launch-default"
If WScript.Arguments.Count > 0 Then
    uriArg = Trim(WScript.Arguments(0))
    If Left(LCase(uriArg), 9) = "claude://" Then
        cmd = cmd & " --uri """ & Replace(uriArg, """", "") & """"
    End If
End If

sh.Run cmd, 0, False
