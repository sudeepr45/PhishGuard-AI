const configuredApiBase = import.meta.env.VITE_API_BASE_URL?.trim()

export const API_BASE = (configuredApiBase || '/api').replace(/\/+$/, '')
export const PUBLIC_DEMO_MODE = import.meta.env.VITE_PUBLIC_DEMO?.trim().toLowerCase() === 'true'
const configuredWebsiteInspection = import.meta.env.VITE_ENABLE_WEBSITE_INSPECTION?.trim().toLowerCase()
export const WEBSITE_INSPECTION_ENABLED = import.meta.env.DEV && configuredWebsiteInspection !== 'false'
