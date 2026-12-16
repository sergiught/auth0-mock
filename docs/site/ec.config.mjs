import { defineEcConfig } from '@astrojs/starlight/expressive-code';

export default defineEcConfig({
	themes: ['catppuccin-mocha', 'github-light'],
	// Light theme: remap comments, keywords and strings to AA-contrast muted / violet / cyan.
	customizeTheme: (theme) => {
		if (theme.type !== 'light') return theme;
		const rule = (scope, foreground) => ({ scope, settings: { foreground } });
		theme.settings.push(
			rule(['comment', 'punctuation.definition.comment'], '#5b5b6b'),
			rule(['keyword', 'storage', 'storage.type', 'support.function', 'entity.name.command'], '#6d28d9'),
			rule(['string', 'string.quoted', 'punctuation.definition.string'], '#0e7490'),
		);
		return theme;
	},
	styleOverrides: {
		borderRadius: '12px',
		borderColor: 'var(--au-panel-border)',
		codeBackground: 'var(--au-code-bg)',
		codeFontFamily: 'var(--sl-font-mono)',
		uiFontFamily: 'var(--sl-font-mono)',
		frames: {
			frameBoxShadowCssValue: 'var(--au-shadow)',
			editorTabBarBackground: 'var(--au-panel)',
			editorActiveTabBackground: 'var(--au-code-bg)',
			terminalTitlebarBackground: 'var(--au-panel)',
			terminalBackground: 'var(--au-code-bg)',
		},
	},
});
