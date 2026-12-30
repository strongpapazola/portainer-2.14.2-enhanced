package cli

import (
	"context"
	"encoding/json"
	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/retry"

	"github.com/pkg/errors"
	portainer "github.com/portainer/portainer/api"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NamespaceAccessPoliciesDeleteNamespace removes stored policies associated with a given namespace
func (kcl *KubeClient) NamespaceAccessPoliciesDeleteNamespace(ns string) error {
	kcl.lock.Lock()
	defer kcl.lock.Unlock()

	policies, err := kcl.GetNamespaceAccessPolicies()
	if err != nil {
		return errors.WithMessage(err, "failed to fetch access policies")
	}

	delete(policies, ns)

	return kcl.UpdateNamespaceAccessPolicies(policies)
}

// GetNamespaceAccessPolicies gets the namespace access policies
// from config maps in the portainer namespace
func (kcl *KubeClient) GetNamespaceAccessPolicies() (map[string]portainer.K8sNamespaceAccessPolicy, error) {
	configMap, err := kcl.cli.CoreV1().ConfigMaps(portainerNamespace).Get(context.TODO(), portainerConfigMapName, metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}

	accessData := configMap.Data[portainerConfigMapAccessPoliciesKey]
	if accessData == "" {
		return nil, nil
	}

	var policies map[string]portainer.K8sNamespaceAccessPolicy
	err = json.Unmarshal([]byte(accessData), &policies)
	if err != nil {
		return nil, err
	}
	return policies, nil
}

// UpdateNamespaceAccessPolicies updates the namespace access policies
func (kcl *KubeClient) UpdateNamespaceAccessPolicies(accessPolicies map[string]portainer.K8sNamespaceAccessPolicy) error {
	data, err := json.Marshal(accessPolicies)
	if err != nil {
		return err
	}

	configMap, err := kcl.cli.CoreV1().ConfigMaps(portainerNamespace).Get(context.TODO(), portainerConfigMapName, metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return err
	}

	if configMap.Data == nil {
		configMap.Data = map[string]string{}
	}
	configMap.Data[portainerConfigMapAccessPoliciesKey] = string(data)
	_, err = kcl.cli.CoreV1().ConfigMaps(portainerNamespace).Update(context.TODO(), configMap, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

// SetNamespacePolicy merges only the selected namespace in the versioned ConfigMap.
func (kcl *KubeClient) SetNamespacePolicy(ns string, policy portainer.K8sNamespaceAccessPolicy) error {
	kcl.lock.Lock()
	defer kcl.lock.Unlock()
	ctx := context.Background()
	if _, err := kcl.cli.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil {
		return err
	}
	maps := kcl.cli.CoreV1().ConfigMaps(portainerNamespace)
	return retry.OnError(retry.DefaultRetry, func(err error) bool { return k8serrors.IsConflict(err) || k8serrors.IsAlreadyExists(err) }, func() error {
		cm, err := maps.Get(ctx, portainerConfigMapName, metav1.GetOptions{})
		create := k8serrors.IsNotFound(err)
		if create {
			cm = &v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: portainerConfigMapName, Namespace: portainerNamespace}}
		} else if err != nil {
			return err
		}
		var policies map[string]portainer.K8sNamespaceAccessPolicy
		if raw := cm.Data[portainerConfigMapAccessPoliciesKey]; raw != "" {
			if err := json.Unmarshal([]byte(raw), &policies); err != nil {
				return err
			}
		}
		if policies == nil {
			policies = map[string]portainer.K8sNamespaceAccessPolicy{}
		}
		if len(policy.UserAccessPolicies)+len(policy.TeamAccessPolicies) == 0 {
			delete(policies, ns)
		} else {
			policies[ns] = policy
		}
		raw, err := json.Marshal(policies)
		if err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[portainerConfigMapAccessPoliciesKey] = string(raw)
		if create {
			_, err = maps.Create(ctx, cm, metav1.CreateOptions{})
		} else {
			_, err = maps.Update(ctx, cm, metav1.UpdateOptions{})
		}
		return err
	})
}
