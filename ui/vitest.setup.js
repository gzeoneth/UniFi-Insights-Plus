import '@testing-library/jest-dom'
import { afterEach } from 'vitest'
import { clearResultCache } from './src/lib/sessionCache'

afterEach(clearResultCache)
