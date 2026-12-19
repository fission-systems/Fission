import {loadFont as loadMono} from '@remotion/google-fonts/JetBrainsMono';
import {loadFont as loadSans} from '@remotion/google-fonts/Inter';

export const mono = loadMono('normal', {
  weights: ['400', '600', '700'],
  subsets: ['latin'],
}).fontFamily;
export const sans = loadSans('normal', {
  weights: ['400', '600', '800'],
  subsets: ['latin'],
}).fontFamily;

// The trace gradient of docs/assets/branding/fission-mark.svg.
export const brand = {
  blue: '#159CFF',
  azure: '#3E85FB',
  violet: '#7059F6',
  magenta: '#C13FD6',
  orange: '#FF7A2F',
  amber: '#FFA81C',
  pad: '#7B61FF',
};
export const brandGradient = `linear-gradient(90deg, ${brand.blue}, ${brand.violet} 40%, ${brand.magenta} 65%, ${brand.orange} 88%, ${brand.amber})`;

export const ui = {
  bg0: '#070A14',
  bg1: '#0E1426',
  window: '#0D1221',
  windowBar: '#151C30',
  border: 'rgba(148, 163, 214, 0.16)',
  text: '#D7DEF0',
  dim: '#7C87A6',
  prompt: '#4FD1A5',
};

// Syntax colours for C, JSON and the CLI's own ANSI output.
export const syntax = {
  keyword: '#C792EA',
  type: '#5FC8F5',
  func: '#82AAFF',
  number: '#F78C6C',
  string: '#C3E88D',
  comment: '#5C6A8A',
  punct: '#8F9BB8',
  key: '#FFCB6B',
  literal: '#FF8FB1',
};
