import { NextResponse } from 'next/server';
import pool from '@/lib/db';

export const dynamic = 'force-dynamic';

export async function GET() {
    try {
        await pool.query('SELECT 1');
        return NextResponse.json({ ok: true, status: 'ready' });
    } catch (error) {
        console.error('Management readiness check failed:', error);
        return NextResponse.json(
            { ok: false, status: 'not_ready' },
            { status: 503 },
        );
    }
}
