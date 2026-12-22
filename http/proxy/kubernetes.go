package proxy

import (
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"

	"k8s.io/client-go/rest"
)

func NewKubernetesProxy() http.Handler {
	proxy, err := newInClusterKubernetesProxy()
	if err == nil {
		return proxy
	}

	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		log.Printf("Kubernetes API proxy unavailable: %v", err)
		http.Error(w, "Kubernetes API proxy unavailable", http.StatusServiceUnavailable)
	})
}

func newInClusterKubernetesProxy() (http.Handler, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	if config.CAFile == "" {
		return nil, errors.New("missing Kubernetes cluster CA")
	}
	target, err := url.Parse(config.Host)
	if err != nil {
		return nil, err
	}

	// The Agent handler has already selected the caller's service account token.
	transport, err := rest.TransportFor(&rest.Config{TLSClientConfig: config.TLSClientConfig})
	if err != nil {
		return nil, err
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	return proxy, nil
}
