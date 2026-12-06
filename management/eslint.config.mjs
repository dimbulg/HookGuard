import { FlatCompat } from '@eslint/eslintrc';
import { dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const compat = new FlatCompat({ baseDirectory: __dirname });

export default [
    ...compat.extends('next/core-web-vitals'),
    {
        files: [
            'src/components/ImageWithFallback.tsx',
            'src/components/figma/ImageWithFallback.tsx',
        ],
        rules: {
            '@next/next/no-img-element': 'off',
        },
    },
];
