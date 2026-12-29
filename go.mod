module github.com/ChristopherDavenport/agentredact

go 1.26.0

// The secrets requirement names the version this module is released
// at, and the replace below points at the tree so the release commit
// can name a version the proxy does not serve yet. A consumer's go get
// ignores the replace and gets the require; make extracted builds the
// module with it dropped, the way a consumer does. go install and go
// run pkg@version refuse a module carrying any replace, so a command
// meant for go install lives in a module of its own (AGENTS.md).
require (
	github.com/ChristopherDavenport/agentpolicy v0.0.25
	github.com/ChristopherDavenport/agentredact/secrets v0.0.10
	github.com/ChristopherDavenport/agentsession v0.0.50
	github.com/ChristopherDavenport/openresponses v0.0.28
)

require (
	github.com/ChristopherDavenport/agenttool v0.0.52 // indirect
	github.com/ChristopherDavenport/agentturn v0.0.68 // indirect
)

replace github.com/ChristopherDavenport/agentredact/secrets => ./secrets
