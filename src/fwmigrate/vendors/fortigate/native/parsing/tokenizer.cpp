#include "tokenizer.h"

#include <utility>

namespace fwmigrate::fortigate::parsing {
namespace {

bool IsLineBreak(char ch) noexcept {
    return ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f';
}

bool IsSpace(char ch) noexcept {
    return ch == ' ' || ch == '\t';
}

bool IsWordCharacter(char ch) noexcept {
    return !IsSpace(ch) && !IsLineBreak(ch) && ch != '"' && ch != '\'' && ch != '\\';
}

// Preserve the original evidence for an unfinished logical command.
std::string UnfinishedSource(std::string_view source) {
    std::string result;
    for (size_t i = 0; i < source.size(); ++i) {
        char ch = source[i];
        if (ch == '\r') {
            if (i + 1 < source.size() && source[i + 1] == '\n') ++i;
            ch = '\n';
        }
        if (ch == '\n' && i + 1 == source.size()) break;
        result.push_back(ch);
        if ((ch == '\v' || ch == '\f') && i + 1 < source.size()) result.push_back('\n');
    }
    return result;
}

}  // namespace

Tokenizer::Tokenizer(std::string_view text) : text_(text) {
    if (text_.size() >= 3 && text_.substr(0, 3) == "\xEF\xBB\xBF") {
        pos_ = line_start_ = 3;
    }
}

const LogicalCommand* Tokenizer::Peek() {
    if (!current_ && !finished_) {
        current_ = NextCommand();
        if (!current_) finished_ = true;
    }
    return current_ ? &*current_ : nullptr;
}

LogicalCommand Tokenizer::Take() {
    if (!Peek()) throw ParseException("Unexpected end of command stream");
    LogicalCommand command = std::move(*current_);
    current_.reset();
    return command;
}

std::optional<LogicalCommand> Tokenizer::NextCommand() {
    LogicalCommand cmd;
    Argument word = SourceSpan{};
    auto append_source = [&](size_t offset, size_t length) {
        if (auto* span = std::get_if<SourceSpan>(&word)) {
            if (span->length == 0) {
                *span = {offset, length};
                return;
            }
            if (span->offset + span->length == offset) {
                span->length += length;
                return;
            }
            std::string decoded(text_.substr(span->offset, span->length));
            decoded.append(text_.substr(offset, length));
            word = std::move(decoded);
        } else {
            std::get<std::string>(word).append(text_.substr(offset, length));
        }
    };
    auto append_decoded = [&](char value) {
        if (auto* span = std::get_if<SourceSpan>(&word)) {
            std::string decoded(text_.substr(span->offset, span->length));
            decoded.push_back(value);
            word = std::move(decoded);
        } else {
            std::get<std::string>(word).push_back(value);
        }
    };
    char quote = '\0';
    bool escaped = false;
    bool active = false;
    bool comment = false;
    size_t raw_start = line_start_;

    // An empty quoted keyword is still a completed word.
    bool have_keyword = false;
    auto finish_word = [&]() {
        if (!active) return;
        if (!have_keyword) {
            cmd.keyword = std::string(ArgumentView(word, text_));
            if (const auto* span = std::get_if<SourceSpan>(&word)) cmd.keyword_source = *span;
            have_keyword = true;
        } else {
            cmd.args.push_back(std::move(word));
        }
        word = SourceSpan{};
        active = false;
    };
    auto finish_comment = [&]() {
        auto span = std::get<SourceSpan>(word);
        while (span.length && IsSpace(text_[span.offset + span.length - 1])) --span.length;
        cmd.keyword = std::string(text_.substr(span.offset, span.length));
        cmd.keyword_source = span;
        cmd.comment = true;
    };

    while (pos_ < text_.size()) {
        const Py_ssize_t current_line = line_;
        const size_t current_line_start = line_start_;
        char ch = text_[pos_++];
        if (ch == '\r') {
            if (pos_ < text_.size() && text_[pos_] == '\n') ++pos_;
            ch = '\n';
        }
        const bool line_break = IsLineBreak(ch);
        if (line_break) {
            ++line_;
            line_start_ = pos_;
        }
        if (comment) {
            if (line_break) {
                finish_comment();
                return cmd;
            }
            append_source(pos_ - 1, 1);
            continue;
        }
        if (escaped) {
            escaped = false;
            if (line_break && quote == '\0' && ch == '\n') {
                throw ParseException("Malformed syntax at line " + std::to_string(cmd.start_line) +
                                     ": No escaped character", true);
            }
            if (quote == '"' && ch != '"' && ch != '\\') append_decoded('\\');
            append_decoded(ch);
            active = true;
            cmd.end_line = current_line;
            if (line_break && quote == '\0') {
                finish_word();
                return cmd;
            }
            if (line_break && (ch == '\v' || ch == '\f')) append_decoded('\n');
            continue;
        }
        if (quote) {
            cmd.end_line = current_line;
            if (ch == quote) {
                quote = '\0';
            } else if (ch == '\\' && quote == '"') {
                escaped = true;
            } else if (!line_break) {
                const size_t begin = pos_ - 1;
                while (pos_ < text_.size() && text_[pos_] != quote &&
                       !IsLineBreak(text_[pos_]) && !(quote == '"' && text_[pos_] == '\\')) {
                    ++pos_;
                }
                append_source(begin, pos_ - begin);
            } else {
                if (ch == '\n' && text_[pos_ - 1] == '\n') append_source(pos_ - 1, 1);
                else append_decoded(ch);
                if (line_break && (ch == '\v' || ch == '\f')) append_decoded('\n');
            }
            continue;
        }
        if (line_break) {
            finish_word();
            if (have_keyword) return cmd;
            continue;
        }
        if (IsSpace(ch)) {
            finish_word();
            continue;
        }
        if (!cmd.start_line) {
            cmd.start_line = current_line;
            raw_start = current_line_start;
        }
        cmd.end_line = current_line;
        if (!have_keyword && !active && ch == '#') {
            comment = true;
            append_source(pos_ - 1, 1);
        } else if (ch == '"' || ch == '\'') {
            quote = ch;
            if (!active) word = SourceSpan{pos_, 0};
            active = true;
        } else if (ch == '\\') {
            escaped = true;
            if (!active) word = SourceSpan{pos_, 0};
            active = true;
        } else {
            const size_t begin = pos_ - 1;
            while (pos_ < text_.size() && IsWordCharacter(text_[pos_])) ++pos_;
            append_source(begin, pos_ - begin);
            active = true;
        }
    }
    if (comment) {
        finish_comment();
        return cmd;
    }
    if (quote || escaped) {
        cmd.keyword = UnfinishedSource(text_.substr(raw_start));
        cmd.keyword_source.reset();
        cmd.args.clear();
        cmd.unknown = true;
        return cmd;
    }
    finish_word();
    if (have_keyword) return cmd;
    return std::nullopt;
}

}  // namespace fwmigrate::fortigate::parsing
