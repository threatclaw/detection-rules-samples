# ThreatClaw maison policy — MFA on privileged accounts (ANSSI hygiene / ReCyF access control).
package threatclaw.fr.mfa_privileged_accounts

__rego__metadoc__ := {
	"custom": {
		"controls": {
			"ReCyF": ["8.3"],
			"hygiene-anssi": ["mesure-25"],
			"SecNumCloud-3.2": ["11.2"],
		},
		"severity": "High",
	},
	"id": "TC_FR_MFA_001",
	"title": "Authentification multifacteur obligatoire sur les comptes à privilèges",
	"description": "Vérifie que tout compte disposant de droits d'administration impose une authentification multifacteur. Couvre l'exigence d'hygiène ANSSI sur les comptes privilégiés et le contrôle d'accès ReCyF.",
}

deny contains msg if {
	some a in input.accounts
	a.privileged == true
	not a.mfa_enabled
	msg := sprintf("compte privilégié %q sans MFA (ReCyF 8.3 / hygiène ANSSI)", [a.name])
}
