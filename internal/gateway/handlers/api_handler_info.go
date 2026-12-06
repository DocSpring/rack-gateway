package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/config"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/httpclient"
	gtwlog "github.com/DocSpring/rack-gateway/internal/gateway/logging"
	"github.com/DocSpring/rack-gateway/internal/gateway/rackcert"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
	"github.com/DocSpring/rack-gateway/internal/gateway/version"
)

// GetInfo godoc
// @Summary Get gateway information
// @Description Returns user, rack, and integrations status in a single request for app bootstrap
// @Tags Info
// @Produce json
// @Success 200 {object} InfoResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getInfo
// @Router /info [get]
func (h *APIHandler) GetInfo(c *gin.Context) {
	email := c.GetString("user_email")
	name := c.GetString("user_name")
	rolesVal, _ := c.Get("user_roles")
	roles := normalizeStringSlice(rolesVal)

	dbUser, authUser, err := h.loadUserForInfo(c, email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load user profile"})
		return
	}

	userInfo := h.buildUserInfo(email, name, roles, dbUser, authUser)

	rc, ok := h.primaryRack()
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "rack not configured"})
		return
	}

	rackInfo := h.buildRackSummary(rc)
	integrationsInfo := h.buildIntegrationsInfo()
	versionInfo := VersionInfo{
		Version:    version.Version,
		CommitHash: version.CommitHash,
	}

	response := InfoResponse{
		User:         userInfo,
		Rack:         rackInfo,
		Integrations: integrationsInfo,
		Version:      versionInfo,
	}

	c.JSON(http.StatusOK, response)
}

func (h *APIHandler) loadUserForInfo(c *gin.Context, email string) (*db.User, *auth.User, error) {
	authUser, _ := auth.GetAuthUser(c.Request.Context())
	if authUser != nil && authUser.DBUser != nil {
		return authUser.DBUser, authUser, nil
	}

	dbUser, err := h.database.GetUser(email)
	return dbUser, authUser, err
}

func (h *APIHandler) buildUserInfo(
	email string,
	name string,
	roles []string,
	dbUser *db.User,
	authUser *auth.User,
) UserInfo {
	userInfo := UserInfo{
		Email:            email,
		Name:             name,
		Roles:            roles,
		MFAEnrolled:      false,
		MFARequired:      false,
		HasTrustedDevice: false,
		Permissions:      effectivePermissions(roles, dbUser, authUser),
	}

	if dbUser != nil {
		if strings.TrimSpace(userInfo.Name) == "" {
			userInfo.Name = dbUser.Name
		}
		userInfo.MFAEnrolled = dbUser.MFAEnrolled
		userInfo.PreferredMFAMethod = dbUser.PreferredMFAMethod
	}

	current := h.mfaSettings()
	if db.ShouldEnforceMFA(current, dbUser) {
		userInfo.MFARequired = true
	}

	h.enrichUserInfoWithSession(email, authUser, current, &userInfo)
	if authUser != nil {
		userInfo.MFAPending = db.SessionAwaitingMFA(current, dbUser, authUser.Session)
	}
	return userInfo
}

// effectivePermissions lists what the caller may do: an API token's own permission list, or the
// permissions of a person's current roles.
func effectivePermissions(roles []string, dbUser *db.User, authUser *auth.User) []string {
	if authUser != nil && authUser.IsAPIToken {
		return append([]string{}, authUser.Permissions...)
	}
	if dbUser != nil {
		roles = dbUser.Roles
	}
	rolePerms := rbac.DefaultRolePermissions()
	set := make(map[string]struct{})
	for _, role := range roles {
		for _, perm := range rolePerms[role] {
			set[perm] = struct{}{}
		}
	}
	perms := make([]string, 0, len(set))
	for perm := range set {
		perms = append(perms, perm)
	}
	sort.Strings(perms)
	return perms
}

func (_ *APIHandler) enrichUserInfoWithSession(
	email string,
	authUser *auth.User,
	settings *db.MFASettings,
	userInfo *UserInfo,
) {
	gtwlog.DebugTopicf(
		gtwlog.TopicMFAStepUp,
		"auth_info_step_up_check user_email=%q has_auth_user=%t has_session=%t",
		email,
		authUser != nil,
		authUser != nil && authUser.Session != nil,
	)

	if authUser == nil || authUser.Session == nil {
		return
	}

	if authUser.Session.RecentStepUpAt != nil {
		expires := authUser.Session.RecentStepUpAt.Add(settings.StepUpWindow())
		userInfo.RecentStepUpExpiresAt = &expires
		gtwlog.DebugTopicf(
			gtwlog.TopicMFAStepUp,
			"auth_info_step_up_set user_email=%q recent_step_up_at=%q expires_at=%q",
			email,
			authUser.Session.RecentStepUpAt.Format(time.RFC3339),
			expires.Format(time.RFC3339),
		)
	} else {
		gtwlog.DebugTopicf(
			gtwlog.TopicMFAStepUp,
			"auth_info_step_up_nil user_email=%q session_id=%d",
			email,
			authUser.Session.ID,
		)
	}

	if authUser.Session.TrustedDeviceID != nil && *authUser.Session.TrustedDeviceID > 0 {
		userInfo.HasTrustedDevice = true
	}
}

func (_ *APIHandler) buildRackSummary(rc config.RackConfig) RackSummary {
	alias := strings.TrimSpace(rc.Alias)
	if alias == "" {
		alias = strings.TrimSpace(rc.Name)
		if alias == "" {
			alias = "default"
		}
	}

	return RackSummary{
		Name:  rc.Name,
		Alias: alias,
		Host:  strings.TrimSpace(rc.URL),
	}
}

func (h *APIHandler) buildIntegrationsInfo() IntegrationsInfo {
	return IntegrationsInfo{
		Slack: h.config != nil && strings.TrimSpace(h.config.SlackClientID) != "" &&
			strings.TrimSpace(h.config.SlackClientSecret) != "",
		GitHub:   h.config != nil && strings.TrimSpace(h.config.GitHubToken) != "",
		CircleCI: h.config != nil && strings.TrimSpace(h.config.CircleCIToken) != "",
	}
}

// GetCreatedBy godoc
// @Summary Get resource creator metadata
// @Description Returns creator information for the supplied resource identifiers.
// @Tags Metadata
// @Produce json
// @Param type query string true "Resource type" Enums(app,build,release)
// @Param ids query string false "Comma-separated resource IDs"
// @Success 200 {object} map[string]db.CreatorInfo
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getCreatedBy
// @Router /created-by [get]
func (h *APIHandler) GetCreatedBy(c *gin.Context) {
	typ := strings.TrimSpace(c.Query("type"))
	if typ == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type required"})
		return
	}

	switch typ {
	case "app", "build", "release":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid type"})
		return
	}

	idsParam := strings.TrimSpace(c.Query("ids"))
	if idsParam == "" {
		c.JSON(http.StatusOK, gin.H{})
		return
	}

	ids, ok := parseCreatedByIDs(idsParam)
	if !ok {
		message := fmt.Sprintf("ids takes at most %d IDs of up to %d characters", maxCreatedByIDs, maxCreatedByIDLength)
		c.JSON(http.StatusBadRequest, gin.H{"error": message})
		return
	}

	if len(ids) == 0 {
		c.JSON(http.StatusOK, gin.H{})
		return
	}

	creators, err := h.database.GetResourceCreators(typ, ids)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch creators"})
		return
	}

	c.JSON(http.StatusOK, creators)
}

// The web UI asks for the creators of every release or build it lists, across all apps.
const (
	maxCreatedByIDs      = 1000
	maxCreatedByIDLength = 128
)

// parseCreatedByIDs returns the distinct IDs in a comma-separated list, or false when there are too many or one is
// too long.
func parseCreatedByIDs(param string) ([]string, bool) {
	if len(param) > maxCreatedByIDs*(maxCreatedByIDLength+1) {
		return nil, false
	}
	parts := strings.Split(param, ",")
	ids := make([]string, 0, len(parts))
	seen := map[string]struct{}{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > maxCreatedByIDLength {
			return nil, false
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		ids = append(ids, p)
	}
	return ids, len(ids) <= maxCreatedByIDs
}

func normalizeStringSlice(value interface{}) []string {
	switch v := value.(type) {
	case []string:
		return v
	case []interface{}:
		result := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				result = append(result, s)
			}
		}
		return result
	default:
		return nil
	}
}

// GetRackInfo godoc
// @Summary Get rack system information
// @Description Proxies the rack /system endpoint returning the rack's metadata.
// @Tags Rack
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getRack
// @Router /rack [get]
func (h *APIHandler) GetRackInfo(c *gin.Context) {
	rackConfig, tlsCfg, ok := h.acquireRackContext(c)
	if !ok {
		return
	}

	req, err := http.NewRequestWithContext(
		c.Request.Context(), http.MethodGet, strings.TrimRight(rackConfig.URL, "/")+"/system", http.NoBody,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create request"})
		return
	}
	user := rackConfig.Username
	if user == "" {
		user = "convox"
	}
	req.SetBasicAuth(user, rackConfig.APIKey)

	resp, err := httpclient.NewRackClient(10*time.Second, tlsCfg).Do(req)
	if err != nil {
		if fpErr, ok := rackcert.AsFingerprintMismatch(err); ok {
			logFmt := `{"level":"error","event":"rack_tls_verification_failed",` +
				`"scope":"rack_info","expected_fingerprint":"%s","actual_fingerprint":"%s"}`
			log.Printf(logFmt, fpErr.Expected, fpErr.Actual)
			c.JSON(http.StatusBadGateway, gin.H{"error": "rack certificate verification failed"})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to fetch rack info"})
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// A rack error (a 401 for a wrong API key, a 503 while the rack updates) means the gateway has no rack
	// information to give, even when its body is JSON.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		gtwlog.Warnf("rack info: the rack answered %s", resp.Status)
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("the rack answered %d", resp.StatusCode)})
		return
	}

	var rackInfo map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRackInfoBytes)).Decode(&rackInfo); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to decode rack info"})
		return
	}

	c.JSON(http.StatusOK, rackInfo)
}

// maxRackInfoBytes caps the rack's /system answer the gateway reads; it's a few KB.
const maxRackInfoBytes = 1 << 20
