package protocol

// 本文件把过去只以字符串字面量存在于 internal/relay/hub.go 与
// internal/webui/static/app.js 中的 Message.Type / Message.ErrorCode 词表收敛为常量家族
// （PHASE1_PLAN 任务 P1-I08）。常量是既有线上词表的忠实记录，不改变任何 wire 行为：
// 新增值必须先在实现中出现，再登记到这里，并由 TestMessageTypeVocabularyMatchesSource 守护。
//
// 两套词表互不相同，历史上常被混淆：
//   - MessageType*  是 Message.Type，即帧的顶层判别字段。
//   - ErrorCode*    是 Message.ErrorCode，只在 Type == MessageTypeError 的帧里出现。
// 例如 "invalid_agent" 是 ErrorCode 而不是 Type。
//
// 第一期（PHASE1_PLAN §2）只交付 screen/control 闭环；下方标注"第一期范围外"的分组
// 对应仓库中已有的 Alpha 能力，常量保留以便旧路径继续可测，但 ClientCore 会按
// contracts/phase1/clientcore-api.md §4 以 capability_not_in_phase 拒绝它们。

// 握手与在线状态
const (
	MessageTypeAgentChallenge  = "agent_challenge"
	MessageTypeAgentHello      = "agent_hello"
	MessageTypeAgentReady      = "agent_ready"
	MessageTypeDeviceOffline   = "device_offline"
	MessageTypeDeviceOnline    = "device_online"
	MessageTypeDeviceWaiting   = "device_waiting"
	MessageTypeWatchDevice     = "watch_device"
	MessageTypeError           = "error"
	MessageTypePing            = "ping"
	MessageTypePong            = "pong"
	MessageTypeViewerChallenge = "viewer_challenge"
	MessageTypeViewerCount     = "viewer_count"
	MessageTypeViewerHello     = "viewer_hello"
	MessageTypeViewerReady     = "viewer_ready"
)

// 原生桌面会话与加密元数据
const (
	MessageTypeE2EELivenessProbe   = "e2ee_liveness_probe"
	MessageTypeE2EELivenessReceipt = "e2ee_liveness_receipt"
	MessageTypeScreenProfile       = "screen_profile"
	MessageTypeWebRTCSDPCommitment = "webrtc_sdp_commitment"
	MessageTypeScreenDeliveryIdle  = "screen_delivery_idle"
	MessageTypeTransportPolicy     = "transport_policy"
	MessageTypeNetworkReport       = "network_report"
	MessageTypeWebTransportStatus  = "web_transport_status"
	MessageTypeTrafficReport       = "traffic_report"
	MessageTypeSessionEnded        = "session_ended"
)

// 一次性协助
const (
	MessageTypeAssistanceChallenge      = "assistance_challenge"
	MessageTypeAssistancePolicy         = "assistance_policy"
	MessageTypeAssistanceReady          = "assistance_ready"
	MessageTypeAssistanceResponse       = "assistance_response"
	MessageTypeAssistanceRotate         = "assistance_rotate"
	MessageTypeAssistanceRotateRequired = "assistance_rotate_required"
	MessageTypeAssistInvite             = "assist_invite"
)

// 会话授权与收权
const (
	MessageTypeAccessPolicy            = "access_policy"
	MessageTypeCapabilityEvent         = "capability_event"
	MessageTypeControlRequest          = "control_request"
	MessageTypeControlGrant            = "control_grant"
	MessageTypeControlResult           = "control_result"
	MessageTypeControlUnavailable      = "control_unavailable"
	MessageTypeDeviceTrustUpdate       = "device_trust_update"
	MessageTypeDisconnectAll           = "disconnect_all"
	MessageTypeDisconnectSession       = "disconnect_session"
	MessageTypeSessionCapabilityRevoke = "session_capability_revoke"
	MessageTypeSessionDenied           = "session_denied"
	MessageTypeSessionGrant            = "session_grant"
	MessageTypeSessionList             = "session_list"
	MessageTypeSessionListProbe        = "session_list_probe"
	MessageTypeSessionRequest          = "session_request"
)

// 团队策略
const (
	MessageTypeTeamTrustPolicy            = "team_trust_policy"
	MessageTypeTeamTrustPolicyAck         = "team_trust_policy_ack"
	MessageTypeTeamTrustPolicyUnavailable = "team_trust_policy_unavailable"
)

// 端到端加密信道
const (
	MessageTypeSecureAudio     = "secure_audio"
	MessageTypeSecureClipboard = "secure_clipboard"
	MessageTypeSecureControl   = "secure_control"
	MessageTypeSecureFailed    = "secure_failed"
	MessageTypeSecureFeedback  = "secure_feedback"
	MessageTypeSecureFile      = "secure_file"
	MessageTypeSecureHello     = "secure_hello"
	MessageTypeSecureLiveness  = "secure_liveness"
	MessageTypeSecurePorts     = "secure_ports"
	MessageTypeSecureReady     = "secure_ready"
	MessageTypeSecureSession   = "secure_session"
	MessageTypeSecureTerminal  = "secure_terminal"
)

// 原生控制端处理的加密会话和终端回执（不增加明文中转消息）。
const (
	MessageTypePowerResult                 = "power_result"
	MessageTypeScreenPermissionDenied      = "screen_permission_denied"
	MessageTypeTerminalClosed              = "terminal_closed"
	MessageTypeTerminalError               = "terminal_error"
	MessageTypeTerminalOpened              = "terminal_opened"
	MessageTypeTerminalOutput              = "terminal_output"
	MessageTypeToolTransportFallbackStatus = "tool_transport_fallback_status"
	MessageTypeToolTransportStatus         = "tool_transport_status"
)

// WebRTC 信令
const (
	MessageTypeIceServers         = "ice_servers"
	MessageTypeMode               = "mode"
	MessageTypeTransport          = "transport"
	MessageTypeWebrtcAnswer       = "webrtc_answer"
	MessageTypeWebrtcFailed       = "webrtc_failed"
	MessageTypeWebrtcIceCandidate = "webrtc_ice_candidate"
	MessageTypeWebrtcIceComplete  = "webrtc_ice_complete"
	MessageTypeWebrtcOffer        = "webrtc_offer"
	MessageTypeWebrtcPrepare      = "webrtc_prepare"
	MessageTypeWebrtcPrepared     = "webrtc_prepared"
	MessageTypeWebrtcRenew        = "webrtc_renew"
	MessageTypeWebrtcRestart      = "webrtc_restart"
	MessageTypeWebrtcRestartReady = "webrtc_restart_ready"
)

// 画面与媒体
const (
	MessageTypeAudioCodec              = "audio_codec"
	MessageTypeAudioMediaTransport     = "audio_media_transport"
	MessageTypeAudioTransportSubscribe = "audio_transport_subscribe"
	MessageTypeScreenCodec             = "screen_codec"
	MessageTypeScreenDeliveryFeedback  = "screen_delivery_feedback"
	MessageTypeScreenDemand            = "screen_demand"
	MessageTypeScreenDemandStatus      = "screen_demand_status"
	MessageTypeScreenDisplay           = "screen_display"
	MessageTypeScreenDisplayFailed     = "screen_display_failed"
	MessageTypeScreenDisplays          = "screen_displays"
	MessageTypeScreenKeyframe          = "screen_keyframe"
	MessageTypeScreenMediaTransport    = "screen_media_transport"
	MessageTypeScreenMeta              = "screen_meta"
	MessageTypeScreenPhone             = "screen_phone"
	MessageTypeScreenPipelineSubscribe = "screen_pipeline_subscribe"
	MessageTypeScreenQuality           = "screen_quality"
	MessageTypeScreenQualityFailed     = "screen_quality_failed"
	MessageTypeVideoTransportSubscribe = "video_transport_subscribe"
)

// 输入
const (
	MessageTypeInput                   = "input"
	MessageTypeInputFocusRequest       = "input_focus_request"
	MessageTypeInputFocusRequestCancel = "input_focus_request_cancel"
)

// 传输策略协商
const (
	MessageTypeNativeTransportFeaturesRequest = "native_transport_features_request"
	MessageTypePortTransportFallbackRequest   = "port_transport_fallback_request"
	MessageTypePortTransportRequest           = "port_transport_request"
	MessageTypeToolTransportFallbackRequest   = "tool_transport_fallback_request"
	MessageTypeToolTransportRequest           = "tool_transport_request"
	MessageTypeTransportPolicyRequest         = "transport_policy_request"
	MessageTypeWebTransportRequest            = "web_transport_request"
)

// 中转探测
const (
	MessageTypeRelayDataPlaneProbe       = "relay_data_plane_probe"
	MessageTypeRelayDataPlaneProbeResult = "relay_data_plane_probe_result"
)

// 文件与目录（加密文件通道内）
const (
	MessageTypeDirectoriesList         = "directories_list"
	MessageTypeDirectoryCancel         = "directory_cancel"
	MessageTypeDirectoryDownloadAck    = "directory_download_ack"
	MessageTypeDirectoryDownloadCommit = "directory_download_commit"
	MessageTypeDirectoryDownloadStart  = "directory_download_start"
	MessageTypeDirectoryUploadStart    = "directory_upload_start"
	MessageTypeFileCancel              = "file_cancel"
	MessageTypeFileClipboardCopy       = "file_clipboard_copy"
	MessageTypeFileClipboardCopyFailed = "file_clipboard_copy_failed"
	MessageTypeFileClipboardCopyResult = "file_clipboard_copy_result"
	MessageTypeFileDownloadAck         = "file_download_ack"
	MessageTypeFileDownloadCommit      = "file_download_commit"
	MessageTypeFileDownloadStart       = "file_download_start"
	MessageTypeFileUploadStart         = "file_upload_start"
	MessageTypeFilesList               = "files_list"
	MessageTypeFilesBrowse             = "files_browse"
	MessageTypeFilesBrowseResult       = "files_browse_result"
	MessageTypeFilesBrowseFailed       = "files_browse_failed"
)

// 第一期范围外：唤醒与电源
const (
	MessageTypePowerRequest = "power_request"
	MessageTypeWakeRequest  = "wake_request"
)

// Message.ErrorCode 词表：只在 Type == MessageTypeError 的帧中出现。
const (
	ErrorCodeAdminDisconnect                = "admin_disconnect"
	ErrorCodeAssistanceDisabled             = "assistance_disabled"
	ErrorCodeCapabilityUnavailable          = "capability_unavailable"
	ErrorCodeDeviceOffline                  = "device_offline"
	ErrorCodeGrantGenerationFailed          = "grant_generation_failed"
	ErrorCodeHostAssistanceRateLimited      = "host_assistance_rate_limited"
	ErrorCodeHostConfirmationDenied         = "host_confirmation_denied"
	ErrorCodeHostConfirmationTimeout        = "host_confirmation_timeout"
	ErrorCodeHostGrantChanged               = "host_grant_changed"
	ErrorCodeHostGrantDenied                = "host_grant_denied"
	ErrorCodeHostP2pRequired                = "host_p2p_required"
	ErrorCodeHostPolicyDisabled             = "host_policy_disabled"
	ErrorCodeInvalidAccessPolicy            = "invalid_access_policy"
	ErrorCodeInvalidAgent                   = "invalid_agent"
	ErrorCodeInvalidAgentProof              = "invalid_agent_proof"
	ErrorCodeInvalidAgentRotation           = "invalid_agent_rotation"
	ErrorCodeInvalidAssistanceCredential    = "invalid_assistance_credential"
	ErrorCodeInvalidAssistanceExchange      = "invalid_assistance_exchange"
	ErrorCodeInvalidAssistanceRotation      = "invalid_assistance_rotation"
	ErrorCodeInvalidNativeIntent            = "invalid_native_intent"
	ErrorCodeInvalidRequest                 = "invalid_request"
	ErrorCodeInvalidSessionCapabilityRevoke = "invalid_session_capability_revoke"
	ErrorCodeInvalidShare                   = "invalid_share"
	ErrorCodeInvalidTeamPolicyAck           = "invalid_team_policy_ack"
	ErrorCodeInvalidViewerProof             = "invalid_viewer_proof"
	ErrorCodeP2pRequired                    = "p2p_required"
	ErrorCodeRateLimited                    = "rate_limited"
	ErrorCodeSessionTimeout                 = "session_timeout"
	ErrorCodeTeamPolicyUnavailable          = "team_policy_unavailable"
	ErrorCodeTrustedAccessDisabled          = "trusted_access_disabled"
	ErrorCodeViewerLimit                    = "viewer_limit"
	ErrorCodeViewerUnauthorized             = "viewer_unauthorized"
	ErrorCodeWebrtcRedialDenied             = "webrtc_redial_denied"
	ErrorCodeWebrtcRenewalDenied            = "webrtc_renewal_denied"
	ErrorCodeWebrtcRestartDenied            = "webrtc_restart_denied"
	ErrorCodeWebrtcSdpAuthenticationFailed  = "webrtc_sdp_authentication_failed"
	ErrorCodeWebrtcUnavailable              = "webrtc_unavailable"
)
