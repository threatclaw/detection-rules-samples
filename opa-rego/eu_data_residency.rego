# ThreatClaw maison policy — French/sovereign gap not covered by the CIS/US IaC corpus.
# Requirement text is OUR wording, never ANSSI/ANS verbatim. Tagged with the requirement
# identifiers it provides evidence for (SecNumCloud data-localisation, HDS EU hosting).
package threatclaw.fr.eu_data_residency

__rego__metadoc__ := {
	"custom": {
		"controls": {
			"SecNumCloud-3.2": ["19.1.d"],
			"HDS-v2": ["localisation-ue"],
			"ReCyF": ["8.3"],
		},
		"severity": "High",
	},
	"id": "TC_FR_RESIDENCY_001",
	"title": "Les données doivent être stockées et traitées dans l'Union européenne",
	"description": "Vérifie que chaque ressource de stockage/traitement est déployée dans une région de l'UE. Couvre l'exigence de localisation SecNumCloud et l'hébergement UE HDS que le corpus IaC CIS/US ne teste pas.",
}

# Regions accepted as within the EU (extend per provider as needed).
eu_regions := {
	# AWS
	"eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2",
	"eu-north-1", "eu-south-1", "eu-south-2",
	# Azure
	"francecentral", "francesouth", "germanywestcentral", "westeurope", "northeurope",
	# GCP
	"europe-west1", "europe-west3", "europe-west4", "europe-west9",
}

deny contains msg if {
	some r in input.resources
	r.stores_data == true
	not eu_regions[lower(r.region)]
	msg := sprintf("%s (%s) hors UE: region %q non conforme à la localisation SecNumCloud 19.1.d / HDS", [r.name, r.type, r.region])
}
