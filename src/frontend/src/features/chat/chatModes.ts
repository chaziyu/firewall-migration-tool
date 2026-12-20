import type { ChatMode } from './workspaceChatContext'

export const CHAT_LABELS: Record<ChatMode, string> = {
  general: 'General assistance', report: 'Read Config', collect: 'Live Collect',
  migration: 'Convert Config', sanitize: 'Sanitize Config', portable_cli: 'Portable CLI',
}

export const CHAT_QUESTIONS: Record<ChatMode, string[]> = {
  general: ['How should I troubleshoot firewall connectivity?', 'Explain firewall policy and NAT evaluation', 'What should I check before a firewall migration?'],
  report: ['Summarize interfaces, zones, and routing setup', 'Highlight top validation errors and unresolved references', 'Which policies permit wide/any traffic or lack inspection profiles?'],
  collect: ['What should I check when collection fails?', 'How do I verify API permissions?', 'What is the difference between connection testing and collection?'],
  migration: ['How can I resolve mapping and blocked-item requirements safely?', 'How should I validate NAT, policy order and VPN behavior on the target?', 'Which checks require manual verification before applying this candidate?'],
  sanitize: ['What do these redaction counts mean?', 'What should I review before sharing the result?', 'Does structural validation guarantee confidentiality?'],
  portable_cli: ['What should I verify before applying this CLI?', 'How should I handle guarded secrets?', 'How do I check interface and firmware compatibility?'],
}
