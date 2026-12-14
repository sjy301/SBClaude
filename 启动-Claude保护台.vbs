' SBClaude - Windowless Panel Launcher (Windows)
' Launches core\panel_server.py with zero console window or flash.
Option Explicit

Dim fso, sh, repoDir, panelScript, pyExe, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

repoDir = fso.GetParentFolderName(WScript.ScriptFullName)
panelScript = fso.BuildPath(fso.BuildPath(repoDir, "core"), "panel_server.py")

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
    MsgBox "Python 3.10+ was not found in PATH." & vbCrLf & vbCrLf & _
           "Please install Python 3 from https://www.python.org/downloads/ (check 'Add Python to PATH') and try again.", _
           vbExclamation, "SBClaude"
    WScript.Quit 1
End If

sh.CurrentDirectory = repoDir
cmd = """" & pyExe & """ """ & panelScript & """"
sh.Run cmd, 0, False
