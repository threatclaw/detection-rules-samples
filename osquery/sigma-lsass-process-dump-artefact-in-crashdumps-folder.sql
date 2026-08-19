-- Detects the presence of an LSASS dump file in the "CrashDumps" folder. This could be a sign of LSASS credential dumping. Techniques such as the LSASS Shtinkering have been seen abusing the Windows Err
--
-- references:
--   * https://attack.mitre.org/techniques/T1003/001/
-- platform: windows
-- attack_tactics: Credential Access
-- tags: sigma-derived high T1003.001
SELECT * FROM file WHERE path LIKE 'C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps\%' ESCAPE '\' AND path LIKE '%lsass.exe.%' ESCAPE '\' AND path LIKE '%.dmp' ESCAPE '\';
