package server

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

// The pages build on the app's shadcn components. assets/*.module.css are the app's CSS modules, copied as they
// are; like the app's bundler, the server gives each module's classes names of their own (.variant-outline in
// button.module.css becomes .button-variant-outline) and serves them together as /assets/components.css. The
// template functions below give an element the attributes the app's component of the same name gives it.

var componentModules = []string{"shadcnBase", "button", "input", "alert", "badge", "card"}

var componentsCSS = func() []byte {
	var out bytes.Buffer
	for _, module := range componentModules {
		data, err := assetFiles.ReadFile("assets/" + module + ".module.css")
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(&out, "/* %s.module.css of the app */\n", module)
		out.Write(scopeModule(module, data))
		out.WriteByte('\n')
	}
	return out.Bytes()
}()

// scopeModule turns a CSS module into plain CSS: every class it names gets the module's name in front, and what
// :global() wraps stays as it is.
func scopeModule(module string, css []byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(css); {
		switch {
		case bytes.HasPrefix(css[i:], []byte("/*")):
			end := bytes.Index(css[i+2:], []byte("*/"))
			if end < 0 {
				end = len(css) - i - 4
			}
			out.Write(css[i : i+end+4])
			i += end + 4
		case css[i] == '"' || css[i] == '\'':
			end := bytes.IndexByte(css[i+1:], css[i])
			if end < 0 {
				end = len(css) - i - 2
			}
			out.Write(css[i : i+end+2])
			i += end + 2
		case bytes.HasPrefix(css[i:], []byte(":global(")):
			inner := css[i+len(":global("):]
			depth, end := 1, 0
			for ; end < len(inner) && depth > 0; end++ {
				switch inner[end] {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			out.Write(inner[:end-1])
			i += len(":global(") + end
		case css[i] == '.' && i+1 < len(css) && identStart(css[i+1]) && (i == 0 || !identByte(css[i-1])):
			end := i + 1
			for end < len(css) && identByte(css[end]) {
				end++
			}
			out.WriteString("." + module + "-")
			out.Write(css[i+1 : end])
			i = end
		default:
			out.WriteByte(css[i])
			i++
		}
	}
	return out.Bytes()
}

func identStart(b byte) bool {
	return b == '_' || b == '-' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}
func identByte(b byte) bool { return identStart(b) || '0' <= b && b <= '9' }

// the variants and sizes each component knows, as in the app's components/shadcn
var componentVariants = map[string][]string{
	"button":      {"default", "destructive", "outline", "ghost", "link"},
	"button size": {"default", "xs", "sm", "icon", "icon-xs", "icon-sm"},
	"alert":       {"default", "destructive"},
	"badge":       {"default", "secondary", "outline", "destructive"},
}

func knownVariant(component, variant string) error {
	for _, v := range componentVariants[component] {
		if v == variant {
			return nil
		}
	}
	return fmt.Errorf("the %s has no variant %q", component, variant)
}

func attrs(slot string, classes []string, extra ...string) template.HTMLAttr {
	text := `data-slot="` + slot + `"`
	for i := 0; i+1 < len(extra); i += 2 {
		text += " " + extra[i] + `="` + template.HTMLEscapeString(extra[i+1]) + `"`
	}
	return template.HTMLAttr(text + ` class="` + template.HTMLEscapeString(strings.Join(classes, " ")) + `"`)
}

var componentFuncs = template.FuncMap{
	// button gives a <button> or <a> the app's Button, with its variant and size and any classes of the page's own
	"button": func(variant, size string, classes ...string) (template.HTMLAttr, error) {
		if err := knownVariant("button", variant); err != nil {
			return "", err
		}
		if err := knownVariant("button size", size); err != nil {
			return "", err
		}
		return attrs("button", append([]string{"button-button", "button-variant-" + variant, "button-size-" + size}, classes...),
			"data-variant", variant, "data-size", size), nil
	},
	"input": func(classes ...string) template.HTMLAttr {
		return attrs("input", append([]string{"input-input"}, classes...))
	},
	// alert is the app's Alert; a default one is information, which a screen reader reads without interrupting
	"alert": func(variant string) (template.HTMLAttr, error) {
		if err := knownVariant("alert", variant); err != nil {
			return "", err
		}
		role := "status"
		if variant == "destructive" {
			role = "alert"
		}
		return attrs("alert", []string{"alert-alert", "alert-variant-" + variant}, "role", role), nil
	},
	"alertDescription": func() template.HTMLAttr {
		return attrs("alert-description", []string{"alert-alertDescription"})
	},
	"badge": func(variant string) (template.HTMLAttr, error) {
		if err := knownVariant("badge", variant); err != nil {
			return "", err
		}
		return attrs("badge", []string{"badge-badge", "badge-variant-" + variant}, "data-variant", variant), nil
	},
	// card is the app's Card or one of its parts: header, title, description, action, content or footer
	"card": func(part string, classes ...string) (template.HTMLAttr, error) {
		slot, class := "card", "card-card"
		if part != "" {
			switch part {
			case "header", "title", "description", "action", "content", "footer":
			default:
				return "", fmt.Errorf("the card has no part %q", part)
			}
			slot, class = "card-"+part, "card-card"+strings.ToUpper(part[:1])+part[1:]
		}
		return attrs(slot, append([]string{class}, classes...)), nil
	},
}
