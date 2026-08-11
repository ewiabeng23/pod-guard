package main

import (
	"encoding/json"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func mustJSON(t *testing.T, p pod) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestEvaluate(t *testing.T) {
	allowedRegistries = []string{"registry.internal/"}
	defer func() { allowedRegistries = nil }()

	good := container{
		Name:            "app",
		Image:           "registry.internal/app:1.4.2",
		SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true)},
	}

	cases := []struct {
		name        string
		pod         pod
		wantAllowed bool
	}{
		{"compliant pod is allowed", pod{Spec: podSpec{Containers: []container{good}}}, true},
		{"privileged denied", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "registry.internal/app:1.0", SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true), Privileged: boolPtr(true)}}}}}, false},
		{"hostNetwork denied", pod{Spec: podSpec{HostNetwork: true, Containers: []container{good}}}, false},
		{"missing runAsNonRoot denied", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "registry.internal/app:1.0"}}}}, false},
		{"latest tag denied", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "registry.internal/app:latest", SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true)}}}}}, false},
		{"untagged denied", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "registry.internal/app", SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true)}}}}}, false},
		{"disallowed registry denied", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "docker.io/library/nginx:1.27", SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true)}}}}}, false},
		{"digest pinned allowed", pod{Spec: podSpec{Containers: []container{{Name: "app", Image: "registry.internal/app@sha256:a1b2c3", SecurityContext: &securityContext{RunAsNonRoot: boolPtr(true)}}}}}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, msg := evaluate(mustJSON(t, tc.pod))
			if got != tc.wantAllowed {
				t.Fatalf("allowed=%v want=%v (msg=%q)", got, tc.wantAllowed, msg)
			}
		})
	}
}

func TestBadTag(t *testing.T) {
	cases := map[string]bool{
		"nginx:1.27": false, "nginx:latest": true, "nginx": true,
		"registry.internal:5000/app:1.0": false, "registry.internal:5000/app": true,
		"app@sha256:abc": false,
	}
	for img, want := range cases {
		if got := badTag(img); got != want {
			t.Errorf("badTag(%q)=%v want %v", img, got, want)
		}
	}
}
