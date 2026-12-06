import type { Metadata, Viewport } from 'next'
import { IBM_Plex_Mono, Space_Grotesk } from 'next/font/google'
import './globals.css'

const fontSans = Space_Grotesk({
    subsets: ['latin'],
    variable: '--font-sans',
    display: 'swap',
})

const fontMono = IBM_Plex_Mono({
    subsets: ['latin'],
    variable: '--font-mono',
    weight: ['400', '500', '600'],
    display: 'swap',
})

const metadataBase = (() => {
    const raw = process.env.NEXT_PUBLIC_APP_URL?.trim() || 'http://localhost:3000'
    try {
        return new URL(raw)
    } catch {
        return new URL('http://localhost:3000')
    }
})()

export const viewport: Viewport = {
    themeColor: '#030213',
}

export const metadata: Metadata = {
    metadataBase,
    title: 'HookGuard Management UI',
    description: 'Webhook Gateway Control Plane',
    applicationName: 'HookGuard',
    manifest: '/manifest.webmanifest',
    icons: {
        icon: [
            { url: '/favicon.ico', sizes: 'any' },
            { url: '/favicon-32x32.png', sizes: '32x32', type: 'image/png' },
            { url: '/favicon-16x16.png', sizes: '16x16', type: 'image/png' },
            { url: '/hookguard-logo.png', sizes: '1024x1024', type: 'image/png' },
        ],
        shortcut: ['/favicon.ico'],
        apple: [{ url: '/apple-touch-icon.png', sizes: '180x180', type: 'image/png' }],
    },
    openGraph: {
        type: 'website',
        siteName: 'HookGuard',
        title: 'HookGuard Management UI',
        description: 'Webhook Gateway Control Plane for durable ingest, retries, DLQ, and replay.',
        images: [
            {
                url: '/og-image.png',
                width: 1280,
                height: 640,
                alt: 'HookGuard — Webhook Gateway Control Plane',
            },
        ],
    },
    twitter: {
        card: 'summary_large_image',
        title: 'HookGuard Management UI',
        description: 'Webhook Gateway Control Plane for durable ingest, retries, DLQ, and replay.',
        images: ['/og-image.png'],
    },
}

export default function RootLayout({
    children,
}: {
    children: React.ReactNode
}) {
    return (
        <html lang="en">
            <body className={`${fontSans.variable} ${fontMono.variable} antialiased`}>{children}</body>
        </html>
    )
}
