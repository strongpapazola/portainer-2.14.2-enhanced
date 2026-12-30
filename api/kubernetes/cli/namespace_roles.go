package cli

import (
	"context"
	"fmt"
	"reflect"

	portainer "github.com/portainer/portainer/api"
	rbac "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const namespaceRoleOwner = "io.portainer.namespace-service-account"

func namespaceRules(p portainer.K8sNamespacePermission) []rbac.PolicyRule {
	read := []string{"get", "list", "watch"}
	rules := []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces/status", "pods", "services", "endpoints", "events", "configmaps", "resourcequotas", "limitranges", "persistentvolumeclaims", "replicationcontrollers", "serviceaccounts"}, Verbs: read},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments", "replicasets", "daemonsets", "statefulsets", "controllerrevisions", "deployments/scale", "replicasets/scale", "statefulsets/scale"}, Verbs: read},
		{APIGroups: []string{"batch"}, Resources: []string{"cronjobs", "jobs"}, Verbs: read},
		{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"ingresses", "networkpolicies"}, Verbs: read},
		{APIGroups: []string{"metrics.k8s.io"}, Resources: []string{"pods"}, Verbs: read},
		{APIGroups: []string{"autoscaling"}, Resources: []string{"horizontalpodautoscalers"}, Verbs: read},
	}
	if p.Logs {
		rules = append(rules, rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get"}})
	}
	if p.Scale {
		rules = append(rules, rbac.PolicyRule{APIGroups: []string{"apps"}, Resources: []string{"deployments/scale", "replicasets/scale", "statefulsets/scale"}, Verbs: []string{"update", "patch"}})
	}
	var verbs []string
	if p.WorkloadCreate {
		verbs = append(verbs, "create")
	}
	if p.WorkloadEdit {
		verbs = append(verbs, "update", "patch")
	}
	if p.WorkloadDelete {
		verbs = append(verbs, "delete")
	}
	if len(verbs) != 0 {
		rules = append(rules,
			rbac.PolicyRule{APIGroups: []string{"apps"}, Resources: []string{"deployments", "daemonsets", "statefulsets", "replicasets"}, Verbs: verbs},
			rbac.PolicyRule{APIGroups: []string{"batch"}, Resources: []string{"jobs", "cronjobs"}, Verbs: verbs},
		)
	}
	if p.WorkloadRestart {
		// Native eviction is sufficient for Redeploy. Never grant pod deletion.
		rules = append(rules, rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods/eviction"}, Verbs: []string{"create"}})
	}
	if p.PodExec {
		// The console uses POST via SPDY. Raw upgrades stay blocked at the Hub.
		rules = append(rules, rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}})
	}
	return rules
}

func (kcl *KubeClient) setupNamespaceAccesses(sa string, permissions map[string]portainer.K8sNamespacePermission) error {
	list, err := kcl.cli.CoreV1().Namespaces().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, item := range list.Items {
		ns := item.Name
		p, ok := permissions[ns]
		if ns == portainerNamespace {
			ok = false
		}
		if !ok || !p.Edit {
			if err := kcl.removeNamespaceAccessForServiceAccount(sa, ns); err != nil {
				return err
			}
		}
		if err := kcl.syncNamespaceRole(ns, sa, p, ok && !p.Edit); err != nil {
			return err
		}
		if ok && p.Edit {
			if err := kcl.ensureNamespaceAccessForServiceAccount(sa, ns); err != nil && !kerrors.IsAlreadyExists(err) {
				return err
			}
		}
	}
	return nil
}

// Keep the legacy edit binding for full users only. Restricted users receive a
// dedicated native Role and RoleBinding, scoped to this instance's account.
func (kcl *KubeClient) syncNamespaceRole(ns, sa string, p portainer.K8sNamespacePermission, want bool) error {
	ctx := context.Background()
	name := "portainer-access-" + sa
	meta := metav1.ObjectMeta{Name: name, Namespace: ns, Annotations: map[string]string{namespaceRoleOwner: sa}}
	roles := kcl.cli.RbacV1().Roles(ns)
	bindings := kcl.cli.RbacV1().RoleBindings(ns)
	binding, err := bindings.Get(ctx, name, metav1.GetOptions{})
	if err != nil && !kerrors.IsNotFound(err) {
		return err
	}
	if err == nil && binding.Annotations[namespaceRoleOwner] != sa {
		return fmt.Errorf("unmanaged binding %s/%s", ns, name)
	}
	if !want {
		if err != nil {
			return nil
		}
		if err = bindings.Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &binding.UID}}); err != nil {
			return err
		}
		role, err := roles.Get(ctx, name, metav1.GetOptions{})
		if kerrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if role.Annotations[namespaceRoleOwner] == sa {
			return roles.Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &role.UID}})
		}
		return nil
	}
	missing := kerrors.IsNotFound(err)
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Name: sa, Namespace: portainerNamespace}}
	ref := rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: name}
	if !missing && (binding.RoleRef != ref || !reflect.DeepEqual(binding.Subjects, subjects)) {
		return fmt.Errorf("unexpected binding %s/%s", ns, name)
	}
	rules := namespaceRules(p)
	role, err := roles.Get(ctx, name, metav1.GetOptions{})
	switch {
	case kerrors.IsNotFound(err):
		_, err = roles.Create(ctx, &rbac.Role{ObjectMeta: meta, Rules: rules}, metav1.CreateOptions{})
	case err != nil:
		return err
	case role.Annotations[namespaceRoleOwner] != sa:
		return fmt.Errorf("unmanaged role %s/%s", ns, name)
	case !reflect.DeepEqual(role.Rules, rules):
		role.Rules = rules
		_, err = roles.Update(ctx, role, metav1.UpdateOptions{})
	}
	if err != nil {
		return err
	}
	if missing {
		_, err = bindings.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta, RoleRef: ref, Subjects: subjects}, metav1.CreateOptions{})
	}
	return err
}
