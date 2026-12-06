module github.com/ChristopherDavenport/agentredact/cmd/agentredact

go 1.25.0

// The agentredact requirements name the version this module is released
// at, and the replaces below point at the tree so the release commit can
// name a version the proxy does not serve yet. Between releases make
// extracted skips this module, the tree having moved on from the version
// required; make check builds it against the tree.
require (
	github.com/ChristopherDavenport/agentredact v0.0.5
	github.com/ChristopherDavenport/agentredact/secrets v0.0.5 // indirect
	github.com/ChristopherDavenport/agentsession v0.0.42
)

require github.com/ChristopherDavenport/openresponses v0.0.22

require (
	github.com/ChristopherDavenport/agentpolicy v0.0.20 // indirect
	github.com/ChristopherDavenport/agenttool v0.0.31 // indirect
	github.com/ChristopherDavenport/agentturn v0.0.44 // indirect
)

replace github.com/ChristopherDavenport/agentredact => ../..

replace github.com/ChristopherDavenport/agentredact/secrets => ../../secrets
