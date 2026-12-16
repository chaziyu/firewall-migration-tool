import { createAsaReviewAdapter } from '../adapters/vendorSuggestions'
import * as asaFgApi from './migrationApi'

export const ciscoAsaToFortigateAdapter = createAsaReviewAdapter(asaFgApi, 'conf')
