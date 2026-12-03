module github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents

go 1.27.4

require (
	github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit v0.0.0
	golang.org/x/term v0.48.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit => ../../libs/hostkit
