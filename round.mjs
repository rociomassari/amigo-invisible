import { getStore } from '@netlify/blobs'
import { handle } from '../lib/core.mjs'

// Netlify Function: /api/round  (GET para leer, POST para crear, PUT para actualizar)
export default async (req) => handle(req, getStore({ name: 'rounds', consistency: 'strong' }))

export const config = { path: '/api/round' }
