/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: string): boolean {
  // Block backslash, plus sign, backtick and template interpolation
  if (/[\\+\x60]/.test(input) || input.includes('${')) {
    return false
  }

  // Block dynamic property access (e.g., obj[prop] or obj['prop'])
  if (/[\w\)\}\]'"\x60]\s*\[/.test(input)) {
    return false
  }

  const blockedPatterns = [
    /\bprocess\b/i,
    /\brequire\b/i,
    /\bexec(Sync|File)?\b/i,
    /\bspawn(Sync)?\b/i,
    /\bchild_process\b/i,
    /\bfs\b/i,
    /\bmainModule\b/i,
    /\bglobal\b/i,
    /\bglobalThis\b/i,
    /\bmodule\b/i,
    /\bexports\b/i,
    /\b__dirname\b/i,
    /\b__filename\b/i,
    /\bimport\b/i,
    /\b__proto__\b/i,
    /\bprototype\b/i,
    /\bFunction\b/i,
    /\bReflect\b/i,
    /\bProxy\b/i,
    /\bSymbol\b/i,
    /\bObject\b/i,
    /\bfromCharCode\b/i,
    /\bfromCodePoint\b/i,
    /\batob\b/i,
    /\bbtoa\b/i,
    /\bBuffer\b/i,
    /\beval\b/i,
    /\bconcat\b/i,
    /\bjoin\b/i,
    /\bslice\b/i,
    /\bsubstr(ing)?\b/i,
    /\breplace\b/i,
    /\bsplit\b/i,
    /\breverse\b/i,
    /\breduce\b/i
  ]

  for (const pattern of blockedPatterns) {
    if (pattern.test(input)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      let orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string') {
        orderLinesData = JSON.stringify(orderLinesData)
      }

      if (!isSafeInput(orderLinesData)) {
        res.status(400)
        return next(new Error('Blocked potential remote code execution attempt'))
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
