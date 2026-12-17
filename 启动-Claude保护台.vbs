' SBClaude - Windowless Panel Launcher (Windows)
' Launches core\panel_server.py with zero console window or flash.
Option Explicit

Dim fso, sh, repoDir, panelScript, pyExe, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

repoDir = fso.GetParentFolderName(WScript.ScriptFullName)
panelScript = fso.BuildPath(fso.BuildPath(repoDir, "core"), "panel_server.py")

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
    MsgBox "Python 3.10+ was not found in PATH." & vbCrLf & vbCrLf & _
           "Please install Python 3 from https://www.python.org/downloads/ (check 'Add Python to PATH') and try again.", _
           vbExclamation, "SBClaude"
    WScript.Quit 1
End If

sh.CurrentDirectory = repoDir
cmd = """" & pyExe & """ """ & panelScript & """"
sh.Run cmd, 0, False
