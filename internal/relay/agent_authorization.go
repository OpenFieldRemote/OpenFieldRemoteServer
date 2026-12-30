package relay

import "errors"

const (
	AgentAuthorizationEnrollmentDenied   = "agent_enrollment_denied"
	AgentAuthorizationDeviceRevoked      = "agent_device_revoked"
	AgentAuthorizationKeyMismatch        = "agent_key_mismatch"
	AgentAuthorizationRotationDenied     = "agent_rotation_denied"
	AgentAuthorizationServiceUnavailable = "agent_authorization_unavailable"
)

type AgentAuthorizationError struct {
	code  string
	cause error
}

func NewAgentAuthorizationError(code string, cause error) error {
	if !validAgentAuthorizationCode(code) {
		code = AgentAuthorizationServiceUnavailable
	}
	return &AgentAuthorizationError{code: code, cause: cause}
}

func (e *AgentAuthorizationError) Error() string {
	_, message := agentAuthorizationResponse(e)
	return message
}

func (e *AgentAuthorizationError) Unwrap() error { return e.cause }

func AgentAuthorizationCode(err error) string {
	var authorizationError *AgentAuthorizationError
	if errors.As(err, &authorizationError) && validAgentAuthorizationCode(authorizationError.code) {
		return authorizationError.code
	}
	return AgentAuthorizationServiceUnavailable
}

func validAgentAuthorizationCode(code string) bool {
	switch code {
	case AgentAuthorizationEnrollmentDenied, AgentAuthorizationDeviceRevoked,
		AgentAuthorizationKeyMismatch, AgentAuthorizationRotationDenied,
		AgentAuthorizationServiceUnavailable:
		return true
	default:
		return false
	}
}

func agentAuthorizationResponse(err error) (string, string) {
	code := AgentAuthorizationCode(err)
	switch code {
	case AgentAuthorizationEnrollmentDenied:
		return code, "设备加入令牌不可用"
	case AgentAuthorizationDeviceRevoked:
		return code, "设备已被撤销"
	case AgentAuthorizationKeyMismatch:
		return code, "设备身份与已登记记录不一致"
	case AgentAuthorizationRotationDenied:
		return code, "设备密钥轮换未获接受"
	default:
		return AgentAuthorizationServiceUnavailable, "设备授权服务暂时不可用"
	}
}
