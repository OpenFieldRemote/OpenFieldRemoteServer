package protocol

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// 常量家族只有在与实现保持同步时才有价值。下面两个测试把 messagetype.go 钉死在
// 真实来源上：任何人新增一个 Message.Type 字面量却不登记常量，或登记了一个实现中
// 不存在的常量，都会失败。

func messageTypeConstants(t *testing.T) (types map[string]string, codes map[string]string) {
	t.Helper()
	fileSet := token.NewFileSet()
	parsed, err := parser.ParseFile(fileSet, "messagetype.go", nil, 0)
	if err != nil {
		t.Fatalf("parse messagetype.go: %v", err)
	}
	types = map[string]string{}
	codes = map[string]string{}
	for _, declaration := range parsed.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, spec := range general.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || len(value.Names) != len(value.Values) {
				continue
			}
			for index, name := range value.Names {
				literal, ok := value.Values[index].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					continue
				}
				unquoted, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatalf("unquote %s: %v", name.Name, err)
				}
				switch {
				case strings.HasPrefix(name.Name, "MessageType"):
					types[unquoted] = name.Name
				case strings.HasPrefix(name.Name, "ErrorCode"):
					codes[unquoted] = name.Name
				}
			}
		}
	}
	if len(types) == 0 || len(codes) == 0 {
		t.Fatalf("constant families are empty: %d types, %d codes", len(types), len(codes))
	}
	return types, codes
}

func repositoryGoSources(t *testing.T) []string {
	t.Helper()
	root := filepath.Clean("../..")
	var sources []string
	for _, base := range []string{"cmd", "internal"} {
		err := filepath.Walk(filepath.Join(root, base), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			if strings.HasSuffix(path, "messagetype.go") || strings.HasSuffix(path, "messagetype_test.go") {
				return nil
			}
			sources = append(sources, path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
	if len(sources) == 0 {
		t.Fatal("found no Go sources to scan")
	}
	return sources
}

var (
	// Message 复合字面量里的 Type 字段，以及对已解码 Message 的比较。
	messageTypeFieldPattern      = regexp.MustCompile(`\bType:\s*"([a-z][a-z0-9_]*)"`)
	messageTypeComparisonPattern = regexp.MustCompile(`\b(?:message|msg|incoming|frame|envelope)\.Type\s*==\s*"([a-z][a-z0-9_]*)"`)
	messageTypeSwitchPattern     = regexp.MustCompile(`switch\s+[\w.]*\.Type\s*\{`)
	errorCodeFieldPattern        = regexp.MustCompile(`\bErrorCode:\s*"([a-z][a-z0-9_]*)"`)
	errorCodeComparisonPattern   = regexp.MustCompile(`\.ErrorCode\s*==\s*"([a-z][a-z0-9_]*)"`)
	errorCodeSwitchPattern       = regexp.MustCompile(`switch\s+[\w.]*\.ErrorCode\s*\{`)
	caseLabelPattern             = regexp.MustCompile(`case\s+((?:"[a-z][a-z0-9_]*"\s*,?\s*)+):`)
)

// switchCaseLabels 收集所有 `switch <x>.Type {` / `switch <x>Code {` 分支里的字符串 case
// 标签。词表的相当一部分只以 case 标签形式出现（例如 hub.go 的主 dispatch），漏掉它们
// 会让守护测试产生大量假的"常量未被使用"。
func switchCaseLabels(source string, header *regexp.Regexp) []string {
	var labels []string
	for _, location := range header.FindAllStringIndex(source, -1) {
		depth := 1
		cursor := location[1]
		for cursor < len(source) && depth > 0 {
			switch source[cursor] {
			case '{':
				depth++
			case '}':
				depth--
			}
			cursor++
		}
		for _, match := range caseLabelPattern.FindAllStringSubmatch(source[location[1]:cursor], -1) {
			for _, literal := range regexp.MustCompile(`"([a-z][a-z0-9_]*)"`).FindAllStringSubmatch(match[1], -1) {
				labels = append(labels, literal[1])
			}
		}
	}
	return labels
}

// messageLiteralBodies 返回文件中每个 protocol.Message / Message 复合字面量的花括号内文本，
// 这样 Type: 字段只会从真正的 Message 字面量里被采集，而不会误收其他结构体的同名字段。
func messageLiteralBodies(source string, includeBareMessage bool) []string {
	var bodies []string
	openers := []string{"protocol.Message{"}
	if includeBareMessage {
		openers = append(openers, "Message{")
	}
	for _, opener := range openers {
		for offset := 0; ; {
			index := strings.Index(source[offset:], opener)
			if index < 0 {
				break
			}
			start := offset + index + len(opener)
			if opener == "Message{" && start-len(opener) > 0 {
				previous := source[start-len(opener)-1]
				if previous == '.' || previous == '_' || previous >= 'a' && previous <= 'z' ||
					previous >= 'A' && previous <= 'Z' || previous >= '0' && previous <= '9' {
					offset = start
					continue
				}
			}
			depth := 1
			cursor := start
			for cursor < len(source) && depth > 0 {
				switch source[cursor] {
				case '{':
					depth++
				case '}':
					depth--
				}
				cursor++
			}
			bodies = append(bodies, source[start:cursor])
			offset = start
		}
	}
	return bodies
}

// The open-source export holds the server only, so half of the vocabulary has
// no user there.
func hasClients(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join("..", "agentcontrol"))
	return err == nil
}

func TestMessageTypeVocabularyMatchesSource(t *testing.T) {
	declared, _ := messageTypeConstants(t)
	observed := map[string]string{}
	for _, path := range repositoryGoSources(t) {
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		source := string(payload)
		inProtocolOrRelay := strings.Contains(path, filepath.Join("internal", "protocol")) ||
			strings.Contains(path, filepath.Join("internal", "relay"))
		if !strings.Contains(source, "protocol.Message") && !inProtocolOrRelay {
			continue
		}
		for _, body := range messageLiteralBodies(source, inProtocolOrRelay) {
			for _, match := range messageTypeFieldPattern.FindAllStringSubmatch(body, -1) {
				observed[match[1]] = path
			}
		}
		for _, match := range messageTypeComparisonPattern.FindAllStringSubmatch(source, -1) {
			observed[match[1]] = path
		}
		for _, label := range switchCaseLabels(source, messageTypeSwitchPattern) {
			observed[label] = path
		}
	}

	for value, path := range observed {
		if _, ok := declared[value]; !ok {
			t.Errorf("Message.Type %q is used in %s but has no MessageType constant in messagetype.go", value, path)
		}
	}
	if !hasClients(t) {
		return
	}
	for value, name := range declared {
		if _, ok := observed[value]; !ok {
			t.Errorf("constant %s = %q is declared but no longer used by any implementation", name, value)
		}
	}
}

func TestErrorCodeVocabularyMatchesSource(t *testing.T) {
	_, declared := messageTypeConstants(t)
	observed := map[string]string{}
	for _, path := range repositoryGoSources(t) {
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		source := string(payload)
		inProtocolOrRelay := strings.Contains(path, filepath.Join("internal", "protocol")) ||
			strings.Contains(path, filepath.Join("internal", "relay"))
		if !strings.Contains(source, "protocol.Message") && !inProtocolOrRelay {
			continue
		}
		// ErrorCode 只从 Message 字面量体内采集：cmd/agent 中还存在大量同名的内层
		// 安全信道失败码（transfer_busy、clipboard_image_too_large 等），它们以函数
		// 实参传递，不属于 Message.ErrorCode 词表。
		for _, body := range messageLiteralBodies(source, inProtocolOrRelay) {
			for _, match := range errorCodeFieldPattern.FindAllStringSubmatch(body, -1) {
				observed[match[1]] = path
			}
		}
		// `.ErrorCode` 这个字段名并非 Message 独有（例如 agentcontrol 的 Windows 更新
		// 运行记录也有同名字段），因此比较与 switch 只在 relay/protocol 包内采集，
		// 那里 `.ErrorCode` 一定指 Message。
		if !inProtocolOrRelay {
			continue
		}
		for _, match := range errorCodeComparisonPattern.FindAllStringSubmatch(source, -1) {
			observed[match[1]] = path
		}
		for _, label := range switchCaseLabels(source, errorCodeSwitchPattern) {
			observed[label] = path
		}
	}

	for value, path := range observed {
		if _, ok := declared[value]; !ok {
			t.Errorf("Message.ErrorCode %q is used in %s but has no ErrorCode constant in messagetype.go", value, path)
		}
	}
	if !hasClients(t) {
		return
	}
	for value, name := range declared {
		if _, ok := observed[value]; !ok {
			t.Errorf("constant %s = %q is declared but no longer used by any implementation", name, value)
		}
	}
}

// Type 与 ErrorCode 是两套独立词表，历史上被反复混淆（例如 "invalid_agent" 看起来像一种
// 消息，其实是 Type == "error" 帧里的 ErrorCode）。这条测试固定住这个区分。
//
// 少数值合法地同时属于两套词表——"device_offline" 既是独立通知帧，也是 error 帧的原因码。
// 这类重叠必须是显式白名单，不能靠沉默容忍。
func TestMessageTypeAndErrorCodeVocabulariesStaySeparate(t *testing.T) {
	types, codes := messageTypeConstants(t)

	legitimateOverlap := map[string]bool{"device_offline": true}
	for value := range types {
		if _, ok := codes[value]; ok && !legitimateOverlap[value] {
			t.Errorf("%q is declared as both a Message.Type and a Message.ErrorCode; add it to legitimateOverlap only if the wire really uses both", value)
		}
	}
	for value := range legitimateOverlap {
		if _, ok := types[value]; !ok {
			t.Errorf("%q is whitelisted as an overlap but is no longer a Message.Type", value)
		}
		if _, ok := codes[value]; !ok {
			t.Errorf("%q is whitelisted as an overlap but is no longer an ErrorCode", value)
		}
	}

	// 这些值经常被误当作消息类型；钉死它们只在 ErrorCode 侧存在。
	for _, mustBeErrorCodeOnly := range []string{
		"invalid_agent", "invalid_request", "rate_limited", "viewer_unauthorized",
		"invalid_assistance_credential", "invalid_viewer_proof", "host_policy_disabled",
	} {
		if _, ok := types[mustBeErrorCodeOnly]; ok {
			t.Errorf("%q is an ErrorCode, not a Message.Type", mustBeErrorCodeOnly)
		}
		if _, ok := codes[mustBeErrorCodeOnly]; !ok {
			t.Errorf("ErrorCode %q lost its constant", mustBeErrorCodeOnly)
		}
	}
}
