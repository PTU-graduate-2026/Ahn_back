package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.SbomComponentRepository;
import com.safelink.backend.Repository.SbomFileRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.entity.SbomFile;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// 회원 탈퇴: 본인확인 후 회원 정보와 그 회원이 올린 파일/분석 결과를 모두 삭제한다.
@Service
public class MemberWithdrawService {

    @Autowired
    private MemberRepository memberRepository;

    @Autowired
    private MemberService memberService;

    @Autowired
    private SbomFileRepository sbomFileRepository;

    @Autowired
    private ScanResultRepository scanResultRepository;

    @Autowired
    private SbomComponentRepository sbomComponentRepository;

    @Transactional
    public ApiResponse withdraw(Long membSeq, String membPwd, String googleIdToken) {
        Member member = memberRepository.findByMembSeq(membSeq).orElse(null);
        if (member == null) {
            return new ApiResponse(false, "회원 정보를 찾을 수 없습니다.");
        }

        ApiResponse identityFailure = memberService.verifyIdentityForWithdraw(member, membPwd, googleIdToken);
        if (identityFailure != null) {
            return identityFailure;
        }

        // 1) DB: 취약점 결과 → 구성요소 → 파일 → 회원 순서로 삭제 (한 트랜잭션이라 중간에 실패하면 전부 되돌아감)
        List<SbomFile> files = sbomFileRepository.findByMembSeqOrderByUploadDtDesc(membSeq);
        List<Long> fileSeqs = files.stream().map(SbomFile::getFileSeq).toList();
        List<String> uploadedPaths = files.stream().map(SbomFile::getFilePath).toList();
        if (!fileSeqs.isEmpty()) {
            scanResultRepository.deleteByFileSeqIn(fileSeqs);
            sbomComponentRepository.deleteByFileSeqIn(fileSeqs);
            sbomFileRepository.deleteAllInBatch(files);
        }
        memberRepository.delete(member);

        // 2) 디스크의 업로드 원본은 DB 삭제가 확정(커밋)된 뒤에 지운다.
        //    먼저 지웠다가 DB 삭제가 롤백되면 "DB엔 있는데 파일은 없는" 상태가 되기 때문.
        deleteFilesAfterCommit(uploadedPaths);

        Map<String, Object> data = new HashMap<>();
        data.put("deletedFileCount", fileSeqs.size());
        return new ApiResponse(true, "회원 탈퇴가 완료되었습니다. 그동안 이용해 주셔서 감사합니다.", data);
    }

    private void deleteFilesAfterCommit(List<String> paths) {
        if (paths.isEmpty()) {
            return;
        }
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            // 트랜잭션 밖에서 호출된 경우(단위 테스트 등)는 바로 지운다.
            deleteQuietly(paths);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                deleteQuietly(paths);
            }
        });
    }

    private void deleteQuietly(List<String> paths) {
        for (String path : paths) {
            if (path == null || path.isBlank()) {
                continue;
            }
            try {
                Files.deleteIfExists(Path.of(path));
            } catch (IOException e) {
                // 파일 삭제 실패는 탈퇴 자체를 막지 않는다 (DB에서는 이미 지워짐). 로그만 남긴다.
                System.err.println("[withdraw] 업로드 파일 삭제 실패: " + path + " - " + e.getMessage());
            }
        }
    }
}
