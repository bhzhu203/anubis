package challenge

import "time"

// Challenge is the metadata about a single challenge issuance.
type Challenge struct {
	IssuedAt       time.Time         `json:"issuedAt"`                 // When the challenge was issued
	Metadata       map[string]string `json:"metadata"`                 // Challenge metadata such as IP address and user agent
	ID             string            `json:"id"`                       // UUID identifying the challenge
	Method         string            `json:"method"`                   // Challenge method
	RandomData     string            `json:"randomData"`               // The random data the client processes
	PolicyRuleHash string            `json:"policyRuleHash,omitempty"` // Hash of the policy rule that issued this challenge
	RedirectURL    string            `json:"redirectURL,omitempty"`    // Validated redirect target saved at issuance
	Host           string            `json:"host,omitempty"`           // Hostname used to select domain-scoped rules at issuance
	Difficulty     int               `json:"difficulty,omitempty"`     // Difficulty that was in effect when issued
	Weight         *int              `json:"weight,omitempty"`         // Policy weight that was in effect when issued
	Spent          bool              `json:"spent"`                    // Has the challenge already been solved?
	Extensions     []string          `json:"extensions"`               // Challenge extensions that must validate before a JWT is issued
}
