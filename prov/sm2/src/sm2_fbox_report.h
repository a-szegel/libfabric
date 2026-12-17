/*
 * Copyright (c) Amazon.com, Inc. or its affiliates. All rights reserved.
 *
 * This software is available to you under a choice of one of two
 * licenses.  You may choose to be licensed under the terms of the GNU
 * General Public License (GPL) Version 2, available from the file
 * COPYING in the main directory of this source tree, or the
 * BSD license below:
 *
 *     Redistribution and use in source and binary forms, with or
 *     without modification, are permitted provided that the following
 *     conditions are met:
 *
 *      - Redistributions of source code must retain the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer.
 *
 *      - Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials
 *        provided with the distribution.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef _SM2_FBOX_REPORT_H_
#define _SM2_FBOX_REPORT_H_

#include <stdbool.h>
#include <stdint.h>

/*
 * How often a fast box state that a running job cannot otherwise see gets
 * reported: once when the count first reaches a floor, and then once per
 * decade. A run that stalls ten million times prints seven lines, and the
 * test on the path is a load and a compare.
 *
 * This lives in a header of its own, with no other dependency, so that
 * prov/sm2/test can check the bookkeeping without linking the provider.
 * Driving it by hand found two faults that this now pins: reporting on three
 * consecutive occurrences when the caller's own gate let the count through
 * late, and reporting on the very first occurrence of a condition that a
 * healthy run also produces.
 *
 *   count  the counter that has just been incremented
 *   next   where the next report is due; zero means the floor is unset
 *   first  the floor, from the shape of the condition rather than picked
 */
static inline bool sm2_fbox_report_due(uint64_t count, uint64_t *next,
				       uint64_t first)
{
	if (!*next)
		/* The count can already be past the floor the first time this
		 * is reached, because the caller may have gated it on
		 * something else. Starting the decades from where it actually
		 * is keeps the first three reports from landing on three
		 * consecutive occurrences. */
		*next = count > first ? count : first;
	if (count < *next)
		return false;
	*next *= 10;
	return true;
}

#endif /* _SM2_FBOX_REPORT_H_ */
