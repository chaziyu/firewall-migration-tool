import { createAsaReviewAdapter } from '../adapters/vendorSuggestions'
import * as asaPaApi from './migrationApi'

export const ciscoAsaToPaloAltoAdapter = createAsaReviewAdapter(asaPaApi, 'set')
