' SBClaude - Windowless Protected Desktop Launcher (Windows)
' Invoked by Desktop shortcut "Claude Desktop (Protected)" or claude:// URI callback.
Option Explicit

Dim fso, sh, scriptDir, repoDir, wdScript, pyExe, cmd, uriArg
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoDir = fso.GetParentFolderName(fso.GetParentFolderName(scriptDir))
wdScript = fso.BuildPath(fso.BuildPath(repoDir, "core"), "slot_watchdog.py")

Function IsPy310Plus(exePath)
    Dim rc
    On Error Resume Next
    rc = sh.Run("""" & exePath & """ -c ""import sys; raise SystemExit(0 if sys.version_info>=(3,10) else 1)""", 0, True)
    If Err.Number <> 0 Then
        Err.Clear
        IsPy310Plus = False
    Else
        IsPy310Plus = (rc = 0)
    End If
    On Error GoTo 0
End Function

Function FindPython()
    Dim pathStr, dirs, names, vers, d, n, v, cand, localPy
    pathStr = sh.ExpandEnvironmentStrings("%PATH%")
    dirs = Split(pathStr, ";")
    names = Array("pythonw.exe", "pyw.exe", "python.exe")
    For Each n In names
        For Each d In dirs
            d = Trim(Replace(d, """", ""))
            If Len(d) > 0 And InStr(LCase(d), "windowsapps") = 0 Then
                cand = fso.BuildPath(d, n)
                If fso.FileExists(cand) Then
                    If IsPy310Plus(cand) Then
                        FindPython = cand
                        Exit Function
                    End If
                End If
            End If
        Next
    Next
    localPy = fso.BuildPath(sh.ExpandEnvironmentStrings("%LOCALAPPDATA%"), "Programs\Python")
    vers = Array("Python314", "Python313", "Python312", "Python311", "Python310")
    If fso.FolderExists(localPy) Then
        For Each v In vers
            d = fso.BuildPath(localPy, v)
            If fso.FolderExists(d) Then
                For Each n In names
                    cand = fso.BuildPath(d, n)
                    If fso.FileExists(cand) Then
                        FindPython = cand
                        Exit Function
                    End If
                Next
            End If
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
