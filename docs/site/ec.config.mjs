import { defineEcConfig } from '@astrojs/starlight/expressive-code';

export default defineEcConfig({
	themes: ['catppuccin-mocha', 'github-light'],
	// Both themes: muted comments, violet keywords, cyan strings (all >= 4.5:1 on the code background).
	customizeTheme: (theme) => {
		const p = theme.type === 'light'
			? { comment: '#5b5b6b', keyword: '#6d28d9', string: '#0e7490' }
			: { comment: '#9a9ab4', keyword: '#c4b5ff', string: '#67e8f9' };
		const rule = (scope, foreground) => ({ scope, settings: { foreground } });
		theme.settings.push(
			rule(['comment', 'punctuation.definition.comment'], p.comment),
			rule(['keyword', 'storage', 'storage.type', 'support.function', 'entity.name.command'], p.keyword),
			rule(['string', 'string.quoted', 'punctuation.definition.string'], p.string),
		);
		return theme;
	},
	// Expose the language on the figure so CSS can draw a header row on untitled blocks.
	plugins: [
		{
			name: 'aurora-language-label',
			hooks: {
				postprocessRenderedBlock: ({ codeBlock, renderData }) => {
					const lang = codeBlock.language;
					if (!lang || /^(text|txt|plaintext|plain|ansi)$/i.test(lang)) return;
					renderData.blockAst.properties = { ...renderData.blockAst.properties, dataAuroraLang: lang };
				},
			},
		},
	],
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
