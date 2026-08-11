package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

type admissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *admissionResponse `json:"response,omitempty"`
}

type admissionRequest struct {
	UID    string          `json:"uid"`
	Object json.RawMessage `json:"object"`
}

type admissionResponse struct {
	UID     string  `json:"uid"`
	Allowed bool    `json:"allowed"`
	Status  *status `json:"status,omitempty"`
}

type status struct {
	Message string `json:"message"`
}

type pod struct {
	Spec podSpec `json:"spec"`
}

type podSpec struct {
	HostNetwork    bool        `json:"hostNetwork"`
	HostPID        bool        `json:"hostPID"`
	HostIPC        bool        `json:"hostIPC"`
	Containers     []container `json:"containers"`
	InitContainers []container `json:"initContainers"`
}

type container struct {
	Name            string           `json:"name"`
	Image           string           `json:"image"`
	SecurityContext *securityContext `json:"securityContext"`
}

type securityContext struct {
	Privileged   *bool `json:"privileged"`
	RunAsNonRoot *bool `json:"runAsNonRoot"`
}

var allowedRegistries []string

func main() {
	certFile := envOr("POD_GUARD_TLS_CERT", "/etc/webhook/tls/tls.crt")
	keyFile := envOr("POD_GUARD_TLS_KEY", "/etc/webhook/tls/tls.key")
	addr := envOr("POD_GUARD_ADDR", ":8443")

	if raw := os.Getenv("POD_GUARD_ALLOWED_REGISTRIES"); raw != "" {
		for _, r := range strings.Split(raw, ",") {
			if r = strings.TrimSpace(r); r != "" {
				allowedRegistries = append(allowedRegistries, r)
			}
		}
	}
	if len(allowedRegistries) == 0 {
		log.Println("WARN: POD_GUARD_ALLOWED_REGISTRIES is empty; registry check disabled")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/validate", handleValidate)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	log.Printf("pod-guard listening on %s (allowed registries: %v)", addr, allowedRegistries)
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}

func handleValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "expected POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	var review admissionReview
	if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
		http.Error(w, "bad admission review", http.StatusBadRequest)
		return
	}

	allowed, msg := evaluate(review.Request.Object)

	resp := admissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Response: &admissionResponse{
			UID:     review.Request.UID,
			Allowed: allowed,
		},
	}
	if !allowed {
		resp.Response.Status = &status{Message: msg}
		log.Printf("DENY uid=%s: %s", review.Request.UID, msg)
	} else {
		log.Printf("ALLOW uid=%s", review.Request.UID)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("encode error: %v", err)
	}
}

func evaluate(raw json.RawMessage) (bool, string) {
	var p pod
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, "pod-guard: could not decode Pod object"
	}

	if p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC {
		return false, "pod-guard: host namespaces (hostNetwork/hostPID/hostIPC) are not allowed"
	}

	all := append([]container{}, p.Spec.Containers...)
	all = append(all, p.Spec.InitContainers...)

	for _, c := range all {
		if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			return false, fmt.Sprintf("pod-guard: container %q is privileged", c.Name)
		}
		if c.SecurityContext == nil || c.SecurityContext.RunAsNonRoot == nil || !*c.SecurityContext.RunAsNonRoot {
			return false, fmt.Sprintf("pod-guard: container %q must set securityContext.runAsNonRoot=true", c.Name)
		}
		if badTag(c.Image) {
			return false, fmt.Sprintf("pod-guard: container %q uses ':latest' or an untagged image; pin a specific tag or digest", c.Name)
		}
		if !registryAllowed(c.Image) {
			return false, fmt.Sprintf("pod-guard: container %q image %q is not from an allowed registry", c.Name, c.Image)
		}
	}
	return true, ""
}

func badTag(image string) bool {
	if strings.Contains(image, "@sha256:") {
		return false
	}
	lastSlash := strings.LastIndex(image, "/")
	nameAndTag := image
	if lastSlash >= 0 {
		nameAndTag = image[lastSlash+1:]
	}
	if !strings.Contains(nameAndTag, ":") {
		return true
	}
	return strings.HasSuffix(nameAndTag, ":latest")
}

func registryAllowed(image string) bool {
	if len(allowedRegistries) == 0 {
		return true
	}
	for _, prefix := range allowedRegistries {
		if strings.HasPrefix(image, prefix) {
			return true
		}
	}
	return false
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
