-- Detects the execution of a text-based file access or inspection utilities to read the content of /etc/sudoers in order to potentially list all users that have sudo rights.
--
-- references:
--   * https://attack.mitre.org/techniques/T1592/004/
-- platform: linux
-- attack_tactics: Reconnaissance
-- tags: sigma-derived medium T1592.004
SELECT * FROM process_events WHERE (path LIKE '%/cat' ESCAPE '\' OR path LIKE '%/ed' ESCAPE '\' OR path LIKE '%/egrep' ESCAPE '\' OR path LIKE '%/emacs' ESCAPE '\' OR path LIKE '%/fgrep' ESCAPE '\' OR path LIKE '%/grep' ESCAPE '\' OR path LIKE '%/head' ESCAPE '\' OR path LIKE '%/less' ESCAPE '\' OR path LIKE '%/more' ESCAPE '\' OR path LIKE '%/nano' ESCAPE '\' OR path LIKE '%/tail' ESCAPE '\') AND cmdline LIKE '% /etc/sudoers%' ESCAPE '\';
